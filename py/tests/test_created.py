"""Offline tests for the sampler of created contracts, against a fake archive node."""

from __future__ import annotations

import json
import sqlite3

import pytest
from test_activity_truth import INGEST
from test_split import GOLDEN, write_exe

from evm_atlas import cli
from evm_atlas.created import created_code, runnable_part, sample_created
from evm_atlas.split import SPLITS, keccak_hex

CODES = [b"\x60\x01\x60\x02" + b"\x01" * n for n in range(1, 25)]


def created(code, at=(), tx="0x1", **extra):
    result = {"address": "0x" + keccak_hex(code)[2:42].upper(), "code": "0x" + code.hex()}
    return {
        "type": "create",
        "traceAddress": [*at],
        "transactionHash": tx,
        "result": result,
    } | extra


def call(at=(), tx="0x1", **extra):
    return {"type": "call", "traceAddress": [*at], "transactionHash": tx, "result": {}} | extra


REVERTED = {"error": "Reverted", "result": None}


@pytest.mark.parametrize(
    ("traces", "count"),
    [
        ([created(CODES[0])], 1),
        ([call(), created(CODES[0], [0]), created(CODES[1], [1, 0])], 2),
        ([created(CODES[0], **REVERTED)], 0),
        ([created(b"")], 0),
        # A creation counts only if every call above it succeeded.
        ([call(**REVERTED), created(CODES[0], [0])], 0),
        ([call(), call([0], **REVERTED), created(CODES[0], [0, 3])], 0),
        ([call(), call([0], **REVERTED), created(CODES[0], [1])], 1),
        ([call(), call([0, 1], **REVERTED), created(CODES[0], [0])], 1),
        ([call(tx="0x2", **REVERTED), created(CODES[0], [0])], 1),
        # Rewards belong to no transaction.
        ([{"type": "reward", "traceAddress": [], "result": None}, created(CODES[0])], 1),
        ([], 0),
    ],
)
def test_only_contracts_that_stay_are_taken(traces, count):
    found = created_code(traces)
    assert len(found) == count
    assert all(address == "0x" + keccak_hex(code)[2:42] for address, code in found)


PROXY = "363d3d373d3d3d363d73" + "aa" * 20 + "5af43d82803e903d91602b57fd5bf3"


@pytest.mark.parametrize(
    ("code", "length"),
    [
        (PROXY + "11" * 32, 45),
        (PROXY + "5b00" * 9, 45),  # nothing jumps to these
        (PROXY, 45),
        # The body behind the first end is where the jump goes, and what follows is data.
        ("6000356006575b00" + "0011", 8),
        ("60003515600a57" + "00" * 3 + "5b6001ff" + "5b00", 14),
        ("600035610009575b00" + "5b00" + "5b00", 11),
        ("60003561000857005b00" + "0011", 10),
        ("6000356200000957005b00" + "0011", 11),
        ("600035600b575b00" + "3400" * 9, 8),  # no `JUMPDEST` is at 11
        ("6000", 2),
        ("60003560", 4),
        ("", 0),
        ("00" + "3444" * 20, 1),
    ],
)
def test_data_behind_the_code_is_left_out(code, length):
    code = bytes.fromhex(code)
    assert runnable_part(code) == code[:length]


def test_proxies_with_other_arguments_are_clones(tmp_path, ingest, monkeypatch):
    codes = [bytes.fromhex(PROXY) + bytes([n]) * n for n in range(1, 25)]
    monkeypatch.setattr(FakeNode, "call", lambda self, method, params: [*map(created, codes)])
    sizes = {split: sample(tmp_path / split, split)["stats"]["ingested"] for split in SPLITS}
    assert sorted(sizes.values()) == [0, 1]
    (split,) = (split for split, size in sizes.items() if size)
    assert sample(tmp_path / "next", split, [tmp_path / split])["stats"]["ingested"] == 0
    assert sample(tmp_path / split, split)["stats"]["ingested"] == 0


class FakeNode:
    """Every block creates one contract of its own, a clone of one, and one that is undone."""

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return None

    def block_number(self):
        return 46_147 + len(CODES)

    def call(self, method, params):
        assert method == "trace_block"
        code = CODES[int(params[0], 16) - 46_147]
        clone = code.replace(b"\x60\x01", b"\x60\x07")
        undone = [call(tx="0x2", **REVERTED), created(b"\x5b" + code, [0], tx="0x2")]
        return [created(code), created(clone, tx="0x3"), *undone]


@pytest.fixture
def ingest(tmp_path, monkeypatch):
    script = INGEST.replace('== "trace"', '== "created"')
    monkeypatch.setenv("EVM_ATLAS_BIN", str(write_exe(tmp_path / "ingest", script)))


def sample(db, split, exclude=()):
    return sample_created(db, split, list(exclude), GOLDEN, rpc=FakeNode(), blocks=len(CODES))


def skeletons(db):
    rows = sqlite3.connect(db).execute("SELECT block_number FROM addresses")
    return sorted(block for (block,) in rows)


def test_each_skeleton_is_in_one_split(tmp_path, ingest):
    dev, holdout = tmp_path / "dev.db", tmp_path / "holdout.db"
    stats = sample(dev, "dev")["stats"]
    sample(holdout, "holdout", [dev])
    assert skeletons(dev) and skeletons(holdout)
    assert sorted(skeletons(dev) + skeletons(holdout)) == [46_147 + n for n in range(len(CODES))]
    assert stats["contracts"] == 2 * len(CODES)
    assert stats["duplicate"] == stats["ingested"] == len(skeletons(dev))
    assert stats["other_split"] == 2 * len(skeletons(holdout))
    # Neither a second run nor a third catalog gets the same code again.
    assert sample(dev, "dev")["stats"]["ingested"] == 0
    assert sample(tmp_path / "third.db", "dev", [dev])["stats"]["ingested"] == 0


def test_the_output_names_no_contract(tmp_path, ingest, monkeypatch, capsys):
    monkeypatch.setattr(cli, "ArchiveRpcClient", lambda url: FakeNode())
    command = ["sample-created", "--db", str(tmp_path / "c.db"), "--split", "holdout"]
    exclude = tmp_path / "other.db"
    sample(exclude, "dev")
    assert cli.main([*command, "--exclude-db", str(exclude), "--blocks", "9"]) == 0
    out, err = capsys.readouterr()
    assert json.loads(out)["stats"]["blocks"] == 9
    assert "0x" not in out + err and "46" not in out + err
