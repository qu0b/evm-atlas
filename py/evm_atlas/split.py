"""Dev / blind-holdout catalog split: blind marker, clone fingerprints, and overlap checks.

A catalog marked `holdout` is *blind*: every consumer in this package may only publish
aggregates over at least `MIN_BLIND_STRATUM` contracts, never per-contract details.
"""

from __future__ import annotations

import json
import re
import sqlite3
import time
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any, TypeVar

import zstandard
from Crypto.Hash import keccak

from .rpc import ArchiveRpcClient, RpcError

T = TypeVar("T")
SPLITS = ("dev", "holdout")
MIN_BLIND_STRATUM = 5
OTHER_STRATUM = "other"
# Far above the 24,576 bytes of EIP-170, for older contracts and later limits.
_MAX_CODE_LEN = 1 << 20
_RPC_CODE_BATCH = 10
_RPC_RATE_LIMITED = -32005
_RPC_ATTEMPTS = 7
_RPC_CODES_PER_SECOND = 24  # stay under shared endpoints' limits: rejections cost more


class BlindCatalogError(RuntimeError):
    """A per-contract operation was attempted on a blind holdout catalog."""


def catalog_split(conn: sqlite3.Connection) -> str | None:
    """Return the split recorded in the catalog, or None for an unmarked catalog."""
    exists = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'catalog_meta'"
    ).fetchone()
    if exists is None:
        return None
    row = conn.execute("SELECT value FROM catalog_meta WHERE key = 'split'").fetchone()
    return row[0] if row else None


def is_blind(conn: sqlite3.Connection) -> bool:
    return catalog_split(conn) == "holdout"


def require_not_blind(db_path: Path, operation: str) -> None:
    """Refuse operations that expose individual contracts of a blind holdout catalog."""
    if not Path(db_path).is_file():
        return
    conn = sqlite3.connect(db_path)
    try:
        blind = is_blind(conn)
    finally:
        conn.close()
    if blind:
        raise BlindCatalogError(f"{operation} exposes individual contracts of a blind holdout")


def mark_split(db_path: Path, split: str) -> None:
    """Record `split`, refusing to relabel a catalog that already holds contracts."""
    if split not in SPLITS:
        raise ValueError(f"split must be one of {SPLITS}, got {split!r}")
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    try:
        current = catalog_split(conn)
        if current == split:
            return
        has_rows = (
            conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'bytecodes'"
            ).fetchone()
            is not None
            and conn.execute("SELECT 1 FROM bytecodes LIMIT 1").fetchone() is not None
        )
        # An unmarked catalog has been open for inspection, so it can only ever become `dev`.
        if current is not None or (has_rows and split == "holdout"):
            raise ValueError(f"refusing to relabel existing {current or 'unmarked'} catalog")
        conn.execute("CREATE TABLE IF NOT EXISTS catalog_meta (key TEXT PRIMARY KEY, value TEXT)")
        conn.execute("INSERT INTO catalog_meta (key, value) VALUES ('split', ?)", (split,))
        conn.commit()
    finally:
        conn.close()


def blind_strata(labels: Iterable[str]) -> dict[str, str]:
    """Map each stratum to a publishable label, pooling strata too small to stay anonymous.

    The pool itself absorbs the next-smallest stratum until it is large enough, since a small
    pool could otherwise be recovered by subtracting visible strata from the totals.
    """
    counts = Counter(labels)
    ordered = sorted(counts, key=lambda label: (counts[label], label))
    pooled = [label for label in ordered if counts[label] < MIN_BLIND_STRATUM]
    if pooled:
        for label in ordered[len(pooled) :]:
            if sum(counts[p] for p in pooled) >= MIN_BLIND_STRATUM:
                break
            pooled.append(label)
    return {label: OTHER_STRATUM if label in pooled else label for label in counts}


def keccak_hex(data: bytes) -> str:
    return "0x" + keccak.new(digest_bits=256, data=data).hexdigest()


def parse_code(raw: Any) -> bytes:
    """Decode 0x-prefixed runtime bytecode; malformed or missing input yields empty bytes."""
    if not isinstance(raw, str) or raw[:2].lower() != "0x":
        return b""
    try:
        return bytes.fromhex(raw[2:])
    except ValueError:
        return b""


def decompress_code(blob: bytes) -> bytes:
    """Decode stored runtime bytecode, refusing a small blob that expands to more than any code."""
    with zstandard.ZstdDecompressor().stream_reader(blob) as reader:
        code = reader.read(_MAX_CODE_LEN + 1)
    if len(code) > _MAX_CODE_LEN:
        raise ValueError(f"stored bytecode is longer than {_MAX_CODE_LEN} bytes")
    return code


def strip_cbor_metadata(code: bytes) -> bytes:
    """Drop a trailing compiler CBOR map (`<map> <be16 length>`) when one is present."""
    if len(code) < 2:
        return code
    start = len(code) - 2 - int.from_bytes(code[-2:], "big")
    if 0 <= start < len(code) - 2 and 0xA1 <= code[start] <= 0xB7:
        return code[:start]
    return code


# An opcode and what is there of its immediate. Every byte matches, so the matches leave nothing out.
_INSTRUCTION = re.compile(
    b"[^\x60-\x7f]|"
    + b"|".join(re.escape(bytes([0x5F + n])) + b".{0,%d}" % n for n in range(1, 33)),
    re.DOTALL,
)


def split_instructions(code: bytes) -> list[bytes]:
    """Cut `code` into its instructions, in the order the EVM uses to find valid jump targets."""
    return _INSTRUCTION.findall(code)


def instructions(code: bytes) -> Iterator[tuple[int, bytes]]:
    """Yield `(opcode, immediate)` for each instruction of `code`."""
    return ((found[0], found[1:]) for found in split_instructions(code))


def opcode_skeleton(code: bytes) -> str:
    """Hash the opcode sequence without PUSH immediates or metadata.

    Clones that differ only in immutables, linked libraries, embedded constants, or metadata
    have distinct codehashes but the same skeleton.
    """
    return keccak_hex(bytes(i[0] for i in split_instructions(strip_cbor_metadata(code))))


def strip_trailing_zero_bits(value: int) -> int:
    return value // (value & -value) if value else 0


def push_constants(code: bytes) -> set[int]:
    """PUSH immediates without trailing zero bits.

    solc writes a left-aligned constant either in full or as a shorter `PUSH` plus `SHL`, dropping
    zero bits as well as zero bytes. Both forms have the same value here.
    """
    return {
        strip_trailing_zero_bits(int.from_bytes(instruction[1:], "big"))
        for instruction in set(split_instructions(strip_cbor_metadata(code)))
        if len(instruction) > 1
    }


def interface_fingerprint(contract_name: Any, abi: Any) -> str | None:
    """Hash the contract name plus its ABI entries; None when there is nothing to compare.

    Catches the same source rebuilt with other compiler settings, and Vyper clones whose
    immutables are appended to the code as data.
    """
    if not isinstance(abi, list) or not abi or not isinstance(contract_name, str):
        return None
    entries = sorted(json.dumps(item, sort_keys=True) for item in abi)
    return keccak_hex(json.dumps([contract_name, entries]).encode())


@dataclass
class Fingerprints:
    codehashes: set[str] = field(default_factory=set)
    skeletons: set[str] = field(default_factory=set)
    interfaces: set[str] = field(default_factory=set)
    damaged: int = 0
    """Stored contracts whose bytecode cannot be read or does not have their codehash."""

    def add(self, code: bytes, contract_name: Any = None, abi: Any = None) -> None:
        self.codehashes.add(keccak_hex(code))
        self.skeletons.add(opcode_skeleton(code))
        interface = interface_fingerprint(contract_name, abi)
        if interface is not None:
            self.interfaces.add(interface)

    def has_codehash(self, code: bytes) -> bool:
        return keccak_hex(code) in self.codehashes

    def has_code(self, code: bytes) -> bool:
        return keccak_hex(code) in self.codehashes or opcode_skeleton(code) in self.skeletons

    def update(self, other: Fingerprints) -> None:
        self.codehashes |= other.codehashes
        self.skeletons |= other.skeletons
        self.interfaces |= other.interfaces

    def overlap(self, other: Fingerprints) -> dict[str, int]:
        return {
            "codehash": len(self.codehashes & other.codehashes),
            "skeleton": len(self.skeletons & other.skeletons),
            "interface": len(self.interfaces & other.interfaces),
        }


def with_rate_limit_backoff(
    request: Callable[[], T], sleep_fn: Callable[[float], None] = time.sleep
) -> T:
    """Run an RPC request, retrying with growing delays while the endpoint is rate limited."""
    for attempt in range(_RPC_ATTEMPTS):
        try:
            return request()
        except RpcError as exc:
            if exc.code != _RPC_RATE_LIMITED or attempt == _RPC_ATTEMPTS - 1:
                raise
            sleep_fn(0.5 * 2**attempt)
    raise AssertionError("unreachable")  # pragma: no cover


def fetch_codes(
    rpc: ArchiveRpcClient,
    addresses: list[str],
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, bytes]:
    """Read runtime bytecode in small batches, backing off when the endpoint is rate limited."""
    codes: dict[str, bytes] = {}
    for start in range(0, len(addresses), _RPC_CODE_BATCH):
        if start:
            sleep_fn(_RPC_CODE_BATCH / _RPC_CODES_PER_SECOND)
        chunk = addresses[start : start + _RPC_CODE_BATCH]
        batch = with_rate_limit_backoff(partial(rpc.get_codes_batch, chunk), sleep_fn)
        codes.update({address: parse_code(raw) for address, raw in batch.items()})
    return codes


def catalog_fingerprints(db_path: Path) -> Fingerprints:
    """Fingerprint every contract in a catalog from its stored bytecode."""
    prints = Fingerprints()
    if not Path(db_path).is_file():
        raise FileNotFoundError(f"catalog not found: {db_path}")
    conn = sqlite3.connect(db_path)
    try:
        stored = conn.execute("SELECT codehash, bytecode_zstd FROM bytecodes").fetchall()
        ground_truth = conn.execute(
            "SELECT contract_name, abi_json FROM verified_ground_truth"
        ).fetchall()
    except sqlite3.OperationalError as exc:
        if "no such table" in str(exc) and catalog_split(conn) is not None:
            return prints  # freshly marked, nothing ingested yet
        raise
    finally:
        conn.close()

    for name, abi_json in ground_truth:
        try:
            abi = json.loads(abi_json)
        except (TypeError, ValueError):
            continue
        interface = interface_fingerprint(name, abi)
        if interface is not None:
            prints.interfaces.add(interface)

    for codehash, blob in stored:
        prints.codehashes.add(codehash.lower())
        try:
            code = decompress_code(blob)
        except (ValueError, zstandard.ZstdError):
            prints.damaged += 1
            continue
        prints.damaged += keccak_hex(code) != codehash.lower()
        prints.skeletons.add(opcode_skeleton(code))
    return prints


def golden_fingerprints(golden_dir: Path) -> Fingerprints:
    prints = Fingerprints()
    paths = sorted((golden_dir / "contracts").glob("*.json"))
    if not paths:
        raise FileNotFoundError(f"no golden contracts under {golden_dir}")
    for path in paths:
        contract: Mapping[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        code = parse_code(contract.get("bytecode"))
        if not code:
            raise ValueError(f"golden contract {path.name} has no parseable bytecode")
        prints.add(code, contract.get("name"), contract.get("abi"))
    return prints
