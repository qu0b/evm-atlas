"""Unit tests for canonical ABI hashing, offline scoring, and the eval loop."""

import json
import math
import sqlite3
import tomllib
from pathlib import Path

import pytest
import zstandard

from evm_atlas.cli import format_eval_summary
from evm_atlas.eval_loop import (
    abi_signature,
    canonical_abi_type,
    compiler_stratum,
    evaluate_contract,
    evaluate_store,
    keccak256_hex,
    normalize_abi_mutability,
    true_compiler,
    with_implied_payable,
)
from evm_atlas.split import instructions, mark_split, parse_code


def test_erc20_transfer_selector():
    item = {
        "type": "function",
        "name": "transfer",
        "inputs": [
            {"name": "to", "type": "address"},
            {"name": "value", "type": "uint256"},
        ],
        "stateMutability": "nonpayable",
    }
    sig = abi_signature(item)
    assert sig == "transfer(address,uint256)"
    assert keccak256_hex(sig)[:10] == "0xa9059cbb"
    assert normalize_abi_mutability(item) == "nonpayable"


def test_tuple_array_abi_signature():
    item = {
        "type": "function",
        "name": "submit",
        "inputs": [
            {
                "name": "orders",
                "type": "tuple[]",
                "components": [
                    {"name": "maker", "type": "address"},
                    {"name": "amount", "type": "uint256"},
                ],
            }
        ],
    }
    assert abi_signature(item) == "submit((address,uint256)[])"


def test_legacy_abi_mutability():
    assert normalize_abi_mutability({"constant": True, "payable": False}) == "view"
    assert normalize_abi_mutability({"constant": False, "payable": True}) == "payable"
    assert normalize_abi_mutability({"constant": False, "payable": False}) == "nonpayable"
    assert normalize_abi_mutability({"stateMutability": "  VIEW  "}) == "view"
    assert normalize_abi_mutability({"stateMutability": 3, "constant": True}) == "view"
    assert normalize_abi_mutability("bad") == "nonpayable"


def test_canonical_abi_type_legacy_aliases_and_arrays():
    cases = {
        "uint": "uint256",
        "uint[]": "uint256[]",
        "int": "int256",
        "int[3]": "int256[3]",
        "fixed": "fixed128x18",
        "fixed[]": "fixed128x18[]",
        "ufixed": "ufixed128x18",
        "ufixed[2][]": "ufixed128x18[2][]",
        "uint8": "uint8",
        "uint160": "uint160",
        "int128": "int128",
        "bytes32": "bytes32",
        "bytes[]": "bytes[]",
        "fixed8x1": "fixed8x1",
        "ufixed16x2": "ufixed16x2",
        "byte": "bytes1",
        "byte[]": "bytes1[]",
    }
    for raw, expected in cases.items():
        assert canonical_abi_type({"type": raw}) == expected

    # Legacy uint alias must produce the same selector as canonical uint256.
    legacy = {
        "type": "function",
        "name": "transfer",
        "inputs": [{"type": "address"}, {"type": "uint"}],
    }
    canonical = {
        "type": "function",
        "name": "transfer",
        "inputs": [{"type": "address"}, {"type": "uint256"}],
    }
    assert abi_signature(legacy) == "transfer(address,uint256)"
    assert keccak256_hex(abi_signature(legacy)) == keccak256_hex(abi_signature(canonical))


def test_canonical_abi_type_deeply_nested_tuples():
    param = {
        "type": "tuple[2]",
        "components": [
            {
                "type": "tuple[]",
                "components": [
                    {"type": "address"},
                    {"type": "uint"},
                ],
            },
            {"type": "bytes32"},
        ],
    }
    assert canonical_abi_type(param) == "((address,uint256)[],bytes32)[2]"

    item = {
        "type": "function",
        "name": "nested",
        "inputs": [param],
    }
    assert abi_signature(item) == "nested(((address,uint256)[],bytes32)[2])"


def test_canonical_abi_type_malformed_inputs():
    assert canonical_abi_type("not-a-dict") == ""
    assert canonical_abi_type({}) == ""
    assert canonical_abi_type({"type": 123}) == ""
    assert (
        canonical_abi_type({"type": "tuple", "components": ["bad", {"type": "uint"}]})
        == "(,uint256)"
    )


def test_canonical_abi_type_edge_cases_and_spec_signatures():
    assert canonical_abi_type({"type": "tuple"}) == "()"
    assert canonical_abi_type({"type": "tuple[]", "components": []}) == "()[]"
    assert canonical_abi_type({"type": "tuple[2][]", "components": None}) == "()[2][]"
    assert canonical_abi_type({"type": "uint[3][]"}) == "uint256[3][]"
    assert canonical_abi_type({"type": "ufixed[]"}) == "ufixed128x18[]"
    assert canonical_abi_type({"type": "int"}) == "int256"
    nested = {
        "type": "tuple[2][]",
        "components": [
            {"type": "uint[3][]"},
            {"type": "tuple[]", "components": [{"type": "int"}, {"type": "ufixed[]"}]},
        ],
    }
    assert canonical_abi_type(nested) == "(uint256[3][],(int256,ufixed128x18[])[])[2][]"

    assert abi_signature({"name": "empty", "inputs": []}) == "empty()"
    assert abi_signature({"name": None, "inputs": [{"type": "uint"}]}) == "(uint256)"
    assert abi_signature({"name": 7, "inputs": "bad"}) == "()"
    assert abi_signature({"inputs": [{"type": "uint"}]}) == "(uint256)"
    assert abi_signature("not-a-dict") == "()"

    # Cross-check legacy aliases and nested tuples against canonical Solidity ABI signatures.
    spec_cases = [
        (
            "safeTransferFrom",
            [{"type": "address"}, {"type": "address"}, {"type": "uint"}, {"type": "bytes"}],
            "safeTransferFrom(address,address,uint256,bytes)",
            "0xb88d4fde",
        ),
        (
            "balanceOfBatch",
            [{"type": "address[]"}, {"type": "uint[]"}],
            "balanceOfBatch(address[],uint256[])",
            "0x4e1273f4",
        ),
        (
            "safeBatchTransferFrom",
            [
                {"type": "address"},
                {"type": "address"},
                {"type": "uint[]"},
                {"type": "uint[]"},
                {"type": "bytes"},
            ],
            "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)",
            "0x2eb2c2d6",
        ),
        (
            "deposit",
            [{"type": "uint"}, {"type": "address"}],
            "deposit(uint256,address)",
            "0x6e553f65",
        ),
        (
            "permit",
            [
                {"type": "address"},
                {"type": "address"},
                {"type": "uint"},
                {"type": "uint"},
                {"type": "uint8"},
                {"type": "bytes32"},
                {"type": "bytes32"},
            ],
            "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
            "0xd505accf",
        ),
        (
            "multicall",
            [{"type": "bytes[]"}],
            "multicall(bytes[])",
            "0xac9650d8",
        ),
        (
            "exactInputSingle",
            [
                {
                    "type": "tuple",
                    "components": [
                        {"type": "address"},
                        {"type": "address"},
                        {"type": "uint24"},
                        {"type": "address"},
                        {"type": "uint"},
                        {"type": "uint"},
                        {"type": "uint"},
                        {"type": "uint160"},
                    ],
                }
            ],
            "exactInputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))",
            "0x414bf389",
        ),
    ]
    for name, inputs, expected_sig, expected_selector in spec_cases:
        sig = abi_signature({"type": "function", "name": name, "inputs": inputs})
        assert sig == expected_sig
        assert keccak256_hex(sig)[:10] == expected_selector


def test_evaluate_contract_tp_fp_fn_and_mutability_confusion():
    abi = [
        {
            "type": "function",
            "name": "transfer",
            "inputs": [{"type": "address"}, {"type": "uint"}],
            "stateMutability": "nonpayable",
        },
        {
            "type": "function",
            "name": "balanceOf",
            "inputs": [{"type": "address"}],
            "stateMutability": "view",
        },
        {
            "type": "function",
            "name": "approve",
            "inputs": [{"type": "address"}, {"type": "uint256"}],
            "stateMutability": "nonpayable",
        },
        {
            "type": "event",
            "name": "Transfer",
            "inputs": [
                {"type": "address", "indexed": True},
                {"type": "address", "indexed": True},
                {"type": "uint256", "indexed": False},
            ],
        },
        {
            "type": "event",
            "name": "Anon",
            "anonymous": True,
            "inputs": [{"type": "uint256"}],
        },
    ]
    transfer_sel = keccak256_hex("transfer(address,uint256)")[:10]
    balance_sel = keccak256_hex("balanceOf(address)")[:10]
    approve_sel = keccak256_hex("approve(address,uint256)")[:10]
    transfer_topic = keccak256_hex("Transfer(address,address,uint256)")
    extra_topic = keccak256_hex("Extra(uint256)")

    analysis = {
        "dispatch": {
            "functions": [
                {"selector": transfer_sel, "mutability": "nonpayable"},
                # Wrong mutability prediction.
                {"selector": balance_sel, "mutability": "nonpayable"},
                # Extra false-positive selector.
                {"selector": "0xdeadbeef", "mutability": "view"},
            ],
            "events": [
                {"topic0": transfer_topic},
                {"topic0": extra_topic},
            ],
        }
    }

    result, confusion = evaluate_contract(
        abi,
        analysis,
        codehash="0xabc",
        contract_name="Token",
        compiler_version="solc 0.8.20",
    )

    assert result.codehash == "0xabc"
    assert result.contract_name == "Token"
    assert result.compiler_version == "solc 0.8.20"
    assert result.gt_selectors == 3
    assert result.pred_selectors == 3
    assert result.tp_selectors == 2
    assert result.missed_selectors == [f"{approve_sel} (approve(address,uint256))"]
    assert result.extra_selectors == ["0xdeadbeef"]
    assert result.gt_events == 1
    assert result.pred_events == 2
    assert result.tp_events == 1
    assert result.mut_checked == 2
    assert result.mut_exact == 1
    assert confusion == {
        "nonpayable": {"nonpayable": 1},
        "view": {"nonpayable": 1},
    }


def test_evaluate_contract_malformed_analysis_and_abi_resilience():
    abi = [
        "not-a-dict",
        None,
        {"type": "constructor", "inputs": []},
        {"type": "fallback"},
        {"type": "receive"},
        {"type": "error", "name": "Err", "inputs": []},
        {"type": "function", "name": "bad", "inputs": "not-a-list"},
        {"type": "function"},
        {"type": "event", "name": "Anon", "anonymous": True, "inputs": []},
        {"type": "event"},
    ]

    for analysis in (
        {},
        {"dispatch": None},
        {"dispatch": {}},
        {
            "dispatch": {
                "functions": [
                    None,
                    "bad",
                    {"selector": 123, "mutability": "view"},
                    {"selector": "0xabcd", "mutability": None},
                ],
                "events": [None, {"topic0": 7}, {"topic0": ""}],
            }
        },
    ):
        result, confusion = evaluate_contract(abi, analysis)
        assert result.gt_selectors == 0
        assert result.gt_events == 0
        assert result.tp_selectors == 0
        assert result.tp_events == 0
        assert result.mut_checked == 0
        assert result.mut_exact == 0
        assert confusion == {}

    result, _ = evaluate_contract(
        [],
        {"dispatch": {"functions": [{"selector": "0xABCD", "mutability": None}]}},
    )
    assert result.pred_selectors == 1
    assert result.tp_selectors == 0

    result, _ = evaluate_contract("not-a-list", {"dispatch": []})
    assert result.gt_selectors == 0
    assert result.gt_events == 0


def test_evaluate_contract_duplicate_uppercase_and_missing_keys():
    transfer_sel = keccak256_hex("transfer(address,uint256)")[:10]
    balance_sel = keccak256_hex("balanceOf(address)")[:10]
    transfer_topic = keccak256_hex("Transfer(address,address,uint256)")
    abi = [
        {
            "type": "function",
            "name": "transfer",
            "inputs": [{"type": "address"}, {"type": "uint"}],
            "stateMutability": "nonpayable",
        },
        {
            "type": "function",
            "name": "transfer",
            "inputs": [{"type": "address"}, {"type": "uint256"}],
            "stateMutability": "nonpayable",
        },
        {
            "type": "function",
            "name": "balanceOf",
            "inputs": [{"type": "address"}],
            "stateMutability": "view",
        },
        {
            "type": "event",
            "name": "Transfer",
            "inputs": [
                {"type": "address", "indexed": True},
                {"type": "address", "indexed": True},
                {"type": "uint", "indexed": False},
            ],
        },
        {
            "type": "event",
            "name": "Transfer",
            "inputs": [
                {"type": "address", "indexed": True},
                {"type": "address", "indexed": True},
                {"type": "uint256", "indexed": False},
            ],
        },
    ]
    analysis = {
        "dispatch": {
            "functions": [
                {
                    "selector": " 0X" + transfer_sel[2:].upper() + " ",
                    "mutability": " NonPayable ",
                },
                {"selector": balance_sel.upper(), "mutability": "VIEW"},
                {"selector": "0XDEADBEEF", "mutability": "view"},
                {"selector": "0xdeadbeef", "mutability": "view"},
                {"selector": "0x1234"},
                {"mutability": "view"},
                {"selector": "   ", "mutability": "view"},
                {"selector": 123, "mutability": "view"},
            ],
            "events": [
                {"topic0": "0X" + transfer_topic[2:].upper()},
                {"topic0": transfer_topic.lower()},
                {"topic0": "0XDEAD"},
                {"topic0": ""},
                {"topic0": 5},
            ],
        }
    }

    result, confusion = evaluate_contract(abi, analysis)

    assert result.gt_selectors == 2
    assert result.pred_selectors == 4
    assert result.tp_selectors == 2
    assert result.extra_selectors == ["0x1234", "0xdeadbeef"]
    assert result.gt_events == 1
    assert result.pred_events == 2
    assert result.tp_events == 1
    assert result.mut_checked == 2
    assert result.mut_exact == 2
    assert confusion == {
        "nonpayable": {"nonpayable": 1},
        "view": {"view": 1},
    }


def _create_eval_db(path, rows):
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE bytecodes (codehash TEXT PRIMARY KEY, analysis_json TEXT NOT NULL)")
    conn.execute(
        """
        CREATE TABLE verified_ground_truth (
            codehash TEXT PRIMARY KEY,
            contract_name TEXT,
            compiler_version TEXT,
            abi_json TEXT NOT NULL
        )
        """
    )
    for codehash, name, compiler, abi, analysis in rows:
        conn.execute(
            "INSERT INTO bytecodes (codehash, analysis_json) VALUES (?, ?)",
            (codehash, json.dumps(analysis)),
        )
        conn.execute(
            """
            INSERT INTO verified_ground_truth (
                codehash, contract_name, compiler_version, abi_json
            ) VALUES (?, ?, ?, ?)
            """,
            (codehash, name, compiler, json.dumps(abi)),
        )
    conn.commit()
    conn.close()


def _create_eval_db_with_compiler(path, rows, *, raw_json=False):
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE bytecodes (codehash TEXT PRIMARY KEY, analysis_json TEXT NOT NULL)")
    conn.execute(
        """
        CREATE TABLE verified_ground_truth (
            codehash TEXT PRIMARY KEY,
            contract_name TEXT,
            compiler TEXT,
            compiler_version TEXT,
            abi_json TEXT NOT NULL
        )
        """
    )
    for codehash, name, compiler, compiler_version, abi, analysis in rows:
        abi_payload = abi if raw_json and isinstance(abi, (str, bytes)) else json.dumps(abi)
        analysis_payload = (
            analysis if raw_json and isinstance(analysis, (str, bytes)) else json.dumps(analysis)
        )
        conn.execute(
            "INSERT INTO bytecodes (codehash, analysis_json) VALUES (?, ?)",
            (codehash, analysis_payload),
        )
        conn.execute(
            """
            INSERT INTO verified_ground_truth (
                codehash, contract_name, compiler, compiler_version, abi_json
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (codehash, name, compiler, compiler_version, abi_payload),
        )
    conn.commit()
    conn.close()


def test_evaluate_store_empty_database(tmp_path):
    db_path = tmp_path / "empty.sqlite"
    _create_eval_db(db_path, [])

    report = evaluate_store(db_path)

    assert report["contracts_evaluated"] == 0
    assert report["selectors"]["precision"] == 0.0
    assert report["selectors"]["recall"] == 0.0
    assert report["selectors"]["f1"] == 0.0
    assert report["events"]["precision"] == 0.0
    assert report["events"]["recall"] == 0.0
    assert report["events"]["f1"] == 0.0
    assert report["mutability"] == {"exact": 0, "checked": 0, "accuracy": 0.0}
    assert report["mutability_confusion"] == {}
    assert report["by_compiler"] == {}
    assert report["per_contract"] == []
    assert {
        "contracts_evaluated",
        "selectors",
        "events",
        "mutability",
        "per_contract",
        "mutability_confusion",
        "by_compiler",
    } <= set(report)


def test_evaluate_store_mixed_compilers_and_partial_misses(tmp_path):
    db_path = tmp_path / "multi.sqlite"

    transfer_sel = keccak256_hex("transfer(address,uint256)")[:10]
    balance_sel = keccak256_hex("balanceOf(address)")[:10]
    deposit_sel = keccak256_hex("deposit()")[:10]
    transfer_topic = keccak256_hex("Transfer(address,address,uint256)")
    deposit_topic = keccak256_hex("Deposit(address,uint256)")

    token_abi = [
        {
            "type": "function",
            "name": "transfer",
            "inputs": [{"type": "address"}, {"type": "uint"}],
            "stateMutability": "nonpayable",
        },
        {
            "type": "function",
            "name": "balanceOf",
            "inputs": [{"type": "address"}],
            "stateMutability": "view",
        },
        {
            "type": "function",
            "name": "approve",
            "inputs": [{"type": "address"}, {"type": "uint256"}],
            "stateMutability": "nonpayable",
        },
        {
            "type": "event",
            "name": "Transfer",
            "inputs": [
                {"type": "address", "indexed": True},
                {"type": "address", "indexed": True},
                {"type": "uint256", "indexed": False},
            ],
        },
    ]
    token_analysis = {
        "dispatch": {
            "functions": [
                {"selector": transfer_sel, "mutability": "nonpayable"},
                {"selector": balance_sel, "mutability": "nonpayable"},
                {"selector": "0xdeadbeef", "mutability": "view"},
            ],
            "events": [
                {"topic0": transfer_topic},
                {"topic0": "0x1234"},
            ],
        }
    }

    vault_abi = [
        {
            "type": "function",
            "name": "deposit",
            "inputs": [],
            "stateMutability": "nonpayable",
        },
        {
            "type": "function",
            "name": "withdraw",
            "inputs": [{"type": "uint256"}],
            "stateMutability": "nonpayable",
        },
        {
            "type": "event",
            "name": "Deposit",
            "inputs": [
                {"type": "address", "indexed": True},
                {"type": "uint256", "indexed": False},
            ],
        },
    ]
    vault_analysis = {
        "dispatch": {
            "functions": [
                {"selector": deposit_sel, "mutability": "nonpayable"},
                {"selector": "0x11111111", "mutability": "view"},
            ],
            "events": [],
        }
    }

    _create_eval_db(
        db_path,
        [
            ("0xaa", "Token", "0.8.20+commit.abc", token_abi, token_analysis),
            ("0xbb", "Vault", "vyper-0.3.10+commit", vault_abi, vault_analysis),
        ],
    )

    report = evaluate_store(db_path)

    assert report["contracts_evaluated"] == 2
    assert report["selectors"]["tp"] == 3
    assert report["selectors"]["pred"] == 5
    assert report["selectors"]["gt"] == 5
    assert report["selectors"]["precision"] == 0.6
    assert report["selectors"]["recall"] == 0.6
    assert report["selectors"]["f1"] == 0.6

    assert report["events"]["tp"] == 1
    assert report["events"]["pred"] == 2
    assert report["events"]["gt"] == 2
    assert report["events"]["precision"] == 0.5
    assert report["events"]["recall"] == 0.5
    assert report["events"]["f1"] == 0.5

    assert report["mutability"] == {"exact": 2, "checked": 3, "accuracy": 0.6667}
    assert report["mutability_confusion"] == {
        "nonpayable": {"nonpayable": 2},
        "view": {"nonpayable": 1},
    }

    by_codehash = {c["codehash"]: c for c in report["per_contract"]}
    assert set(by_codehash) == {"0xaa", "0xbb"}
    assert by_codehash["0xaa"]["tp_selectors"] == 2
    assert by_codehash["0xaa"]["gt_selectors"] == 3
    assert by_codehash["0xaa"]["tp_events"] == 1
    assert by_codehash["0xbb"]["tp_selectors"] == 1
    assert by_codehash["0xbb"]["gt_selectors"] == 2
    assert by_codehash["0xbb"]["tp_events"] == 0
    assert deposit_topic != transfer_topic

    assert set(report["by_compiler"]) == {"solidity 0.8", "vyper 0.3"}

    solidity = report["by_compiler"]["solidity 0.8"]
    assert solidity["contracts"] == 1
    assert solidity["selectors"]["tp"] == 2
    assert solidity["selectors"]["pred"] == 3
    assert solidity["selectors"]["gt"] == 3
    assert solidity["selectors"]["precision"] == 0.6667
    assert solidity["selectors"]["recall"] == 0.6667
    assert solidity["events"]["tp"] == 1
    assert solidity["events"]["pred"] == 2
    assert solidity["events"]["gt"] == 1
    assert solidity["events"]["precision"] == 0.5
    assert solidity["events"]["recall"] == 1.0
    assert solidity["events"]["f1"] == 0.6667
    assert solidity["mutability"] == {"exact": 1, "checked": 2, "accuracy": 0.5}
    assert solidity["mutability_confusion"] == {
        "nonpayable": {"nonpayable": 1},
        "view": {"nonpayable": 1},
    }

    vyper = report["by_compiler"]["vyper 0.3"]
    assert vyper["contracts"] == 1
    assert vyper["selectors"]["tp"] == 1
    assert vyper["selectors"]["pred"] == 2
    assert vyper["selectors"]["gt"] == 2
    assert vyper["selectors"]["precision"] == 0.5
    assert vyper["selectors"]["recall"] == 0.5
    assert vyper["events"]["tp"] == 0
    assert vyper["events"]["pred"] == 0
    assert vyper["events"]["gt"] == 1
    assert vyper["events"]["f1"] == 0.0
    assert vyper["mutability"] == {"exact": 1, "checked": 1, "accuracy": 1.0}
    assert vyper["mutability_confusion"] == {"nonpayable": {"nonpayable": 1}}


def test_evaluate_store_malformed_rows_and_zero_division_prf(tmp_path):
    db_path = tmp_path / "malformed.sqlite"
    abi1 = [
        {"type": "function", "name": "foo", "inputs": [], "stateMutability": "view"},
        {"type": "event", "name": "Ev", "inputs": []},
    ]
    analysis2 = {
        "dispatch": {
            "functions": [{"selector": "0xdeadbeef", "mutability": "view"}],
            "events": [{"topic0": "0xdead"}],
        }
    }
    _create_eval_db_with_compiler(
        db_path,
        [
            ("0x01", "HasGT", "solc", "0.8.20", abi1, {"dispatch": {}}),
            ("0x02", "HasPred", "vyper", "0.3.10", [], analysis2),
            ("0x03", None, None, None, "{bad json", "not json"),
            (
                "0x04",
                "WrongTypes",
                None,
                "0.8.20",
                json.dumps({"type": "function"}),
                json.dumps(["not", "dict"]),
            ),
            ("0x05", b"name-bytes", None, b"\xff", "[]", "{}"),
        ],
        raw_json=True,
    )

    report = evaluate_store(db_path)

    assert report["contracts_evaluated"] == 5
    assert report["selectors"] == {
        "tp": 0,
        "pred": 1,
        "gt": 1,
        "precision": 0.0,
        "recall": 0.0,
        "f1": 0.0,
    }
    assert report["events"] == {
        "tp": 0,
        "pred": 1,
        "gt": 1,
        "precision": 0.0,
        "recall": 0.0,
        "f1": 0.0,
    }
    assert report["mutability"] == {"exact": 0, "checked": 0, "accuracy": 0.0}
    for metric in ("selectors", "events"):
        for key in ("precision", "recall", "f1"):
            assert math.isfinite(report[metric][key])
    assert list(report["by_compiler"]) == ["solidity 0.8", "unknown", "vyper 0.3"]
    assert [c["codehash"] for c in report["per_contract"]] == [
        "0x01",
        "0x02",
        "0x03",
        "0x04",
        "0x05",
    ]
    by_contract = {c["codehash"]: c for c in report["per_contract"]}
    assert by_contract["0x03"]["contract_name"] == "Unknown"
    assert by_contract["0x03"]["compiler_version"] == "unknown"
    assert by_contract["0x05"]["contract_name"] == "Unknown"
    assert by_contract["0x05"]["compiler_version"] == "unknown"


def test_evaluate_store_compiler_column_and_deterministic_diagnostics(tmp_path):
    db_path = tmp_path / "compilers.sqlite"

    def abi_for(name, mutability):
        return [
            {
                "type": "function",
                "name": name,
                "inputs": [],
                "stateMutability": mutability,
            }
        ]

    def analysis_for(name, mutability):
        return {
            "dispatch": {
                "functions": [
                    {
                        "selector": keccak256_hex(f"{name}()")[:10],
                        "mutability": mutability,
                    }
                ],
                "events": [],
            }
        }

    _create_eval_db_with_compiler(
        db_path,
        [
            (
                "0x01",
                "VyperView",
                "vyper",
                "0.3.10",
                abi_for("foo", "view"),
                analysis_for("foo", "payable"),
            ),
            (
                "0x02",
                "VyperNonpay",
                "vyper",
                "0.3.9",
                abi_for("bar", "nonpayable"),
                analysis_for("bar", "view"),
            ),
            (
                "0x03",
                "SolcNonpay",
                "solc",
                "0.8.20",
                abi_for("baz", "nonpayable"),
                analysis_for("baz", "payable"),
            ),
        ],
    )

    report = evaluate_store(db_path)

    # Group keys and confusion buckets are deterministic/sorted, with sums matching the top level.
    assert list(report["by_compiler"]) == ["solidity 0.8", "vyper 0.3"]
    assert list(report["mutability_confusion"]) == ["nonpayable", "view"]
    assert list(report["mutability_confusion"]["nonpayable"]) == ["payable", "view"]
    assert report["mutability_confusion"] == {
        "nonpayable": {"payable": 1, "view": 1},
        "view": {"payable": 1},
    }
    assert [c["codehash"] for c in report["per_contract"]] == ["0x01", "0x02", "0x03"]
    assert report["by_compiler"]["vyper 0.3"]["contracts"] == 2
    assert report["by_compiler"]["solidity 0.8"]["contracts"] == 1

    by_compiler = report["by_compiler"]
    for metric in ("selectors", "events"):
        for field in ("tp", "pred", "gt"):
            total = sum(g[metric][field] for g in by_compiler.values())
            assert total == report[metric][field]
    for field in ("exact", "checked"):
        total = sum(g["mutability"][field] for g in by_compiler.values())
        assert total == report["mutability"][field]
    merged = {}
    for group in by_compiler.values():
        for expected, bucket in group["mutability_confusion"].items():
            dest = merged.setdefault(expected, {})
            for predicted, count in bucket.items():
                dest[predicted] = dest.get(predicted, 0) + count
    assert merged == report["mutability_confusion"]


def _error(name, *types):
    return {"type": "error", "name": name, "inputs": [{"type": t} for t in types]}


def _selector(signature):
    return keccak256_hex(signature)[:10]


@pytest.mark.parametrize("declared", ["fallback", "receive", None])
@pytest.mark.parametrize(("flag", "predicted"), [(True, 1), (False, 0), (None, 0), ("yes", 0)])
def test_fallback_is_scored_per_contract(declared, flag, predicted):
    abi = [{"type": "constructor", "inputs": []}]
    if declared:
        abi += [{"type": declared, "stateMutability": "payable"}] * 2
    result, _ = evaluate_contract(abi, {"dispatch": {"has_fallback_or_receive": flag}})
    expected = (int(bool(declared)), predicted, int(bool(declared) and predicted))
    assert (result.gt_fallback, result.pred_fallback, result.tp_fallback) == expected


@pytest.mark.parametrize(
    ("version", "family", "expected"),
    [
        ("0.8.20+commit.a1b79de6", "solc", ("solc", "0.8.20")),
        ("0.8.20-nightly.2023.5.1+commit.a1b79de6", None, ("solc", "0.8.20")),
        ("v0.4.24+commit.e67f0147", "solc", ("solc", "0.4.24")),
        ("0.3.10+commit.91361694", "vyper", ("vyper", "0.3.10")),
        ("vyper:0.2.15", None, ("vyper", "0.2.15")),
        ("26.1.0", "fe", ("fe", "26.1.0")),
        # The first number is the solc version that Solar is compatible with.
        ("0.8.39+commit.a849fe3d.solar.0.3.1", "solar", ("solar", "0.3.1")),
        ("0.8.38+commit.a2b44354.solar.0.3.0-dev", "solar", ("solar", "0.3.0")),
        ("0.8.39+commit.a849fe3d", "solar", ("solar", None)),
        ("0.8", "solc", ("solc", None)),
        # Yul code has no metadata, and an unknown compiler proves nothing.
        ("0.8.20", "yul", (None, None)),
        (None, None, (None, None)),
    ],
)
def test_true_compiler_is_spelled_like_the_metadata(version, family, expected):
    assert true_compiler(version, family) == expected


@pytest.mark.parametrize(
    ("version", "family", "metadata", "found", "found_version"),
    [
        ("0.8.20+commit.a1b79de6", "solc", ("solc", "0.8.20"), (1, 1, 1), (1, 1, 1)),
        # The metadata of an embedded contract: right family, other version.
        ("0.8.20+commit.a1b79de6", "solc", ("solc", "0.8.24"), (1, 1, 1), (1, 1, 0)),
        ("0.8.20+commit.a1b79de6", "solc", ("solc", "nightly"), (1, 1, 1), (1, 1, 0)),
        ("0.8.20+commit.a1b79de6", "solc", ("solc", None), (1, 1, 1), (1, 0, 0)),
        ("0.8.39+commit.a849fe3d.solar.0.3.1", "solar", ("solc", None), (1, 1, 0), (1, 0, 0)),
        # The right number of the wrong compiler is no version.
        ("0.8.39+commit.a849fe3d.solar.0.3.1", "solar", ("solc", "0.3.1"), (1, 1, 0), (1, 1, 0)),
        ("0.3.10", "vyper", (None, None), (1, 0, 0), (1, 0, 0)),
        # The version of Solar is not known, only the one of solc that it is compatible with.
        ("0.8.39+commit.a849fe3d", "solar", ("solar", "0.3.1"), (1, 1, 1), (0, 0, 0)),
        # Nothing is known about this contract, so naming a compiler is not judged.
        ("", "", ("solc", "0.8.20"), (0, 0, 0), (0, 0, 0)),
    ],
)
def test_compiler_is_scored_by_family_and_version(version, family, metadata, found, found_version):
    analysis = {"metadata": dict(zip(("compiler", "compiler_version"), metadata, strict=True))}
    result, _ = evaluate_contract([], analysis, compiler_version=version, compiler=family)
    assert (result.gt_compiler, result.pred_compiler, result.tp_compiler) == found
    assert (result.gt_version, result.pred_version, result.tp_version) == found_version


@pytest.mark.parametrize("analysis", [{}, None, {"metadata": None}, {"metadata": ["solc"]}])
def test_a_missing_name_is_a_missed_compiler(analysis):
    result, _ = evaluate_contract([], analysis, compiler_version="0.8.20", compiler="solc")
    assert (result.gt_compiler, result.pred_compiler, result.tp_compiler) == (1, 0, 0)
    assert (result.gt_version, result.pred_version) == (1, 0)


def test_store_reports_the_compiler_per_stratum(tmp_path):
    solar = "0.8.39+commit.a849fe3d.solar.0.3.1"
    contracts = [
        ("solc", "0.8.20+commit.a1b79de6", {"compiler": "solc", "compiler_version": "0.8.20"}),
        ("solc", "0.8.21+commit.d9974bed", {"compiler": "solc", "compiler_version": "0.8.20"}),
        ("solar", solar, {"compiler": "solc", "compiler_version": None}),
        ("solar", solar, None),
    ]
    rows = [
        (f"0x{i:064x}", "C", compiler, version, [], {"metadata": metadata})
        for i, (compiler, version, metadata) in enumerate(contracts)
    ]
    _create_eval_db_with_compiler(tmp_path / "c.db", rows)
    report = evaluate_store(tmp_path / "c.db")

    def counts(scores):
        return [tuple(scores[kind][n] for n in ("tp", "pred", "gt")) for kind in kinds]

    kinds = ("compiler", "version")
    assert counts(report) == [(2, 3, 4), (1, 2, 4)]
    strata = report["by_stratum"]
    assert counts(strata["solidity 0.8"]) == [(2, 2, 2), (1, 2, 2)]
    assert counts(strata["solar 0.8"]) == [(0, 1, 2), (0, 0, 2)]


@pytest.mark.parametrize(
    ("match_type", "is_judged"),
    [
        ("exact_match", True),
        ("full_match", True),
        ("match", False),
        ("partial_match", False),
        # Compiled by us, or from a catalog without this column.
        (None, True),
    ],
)
@pytest.mark.parametrize("named", ["0.8.24", "0.8.20"])
def test_a_version_is_only_judged_if_the_metadata_match(tmp_path, match_type, is_judged, named):
    db = tmp_path / "c.db"
    metadata = {"metadata": {"compiler": "solc", "compiler_version": named}}
    row = ("0x01", "Proxy", "solc", "0.8.20+commit.a1b79de6", [], metadata)
    _create_eval_db_with_compiler(db, [row])
    conn = sqlite3.connect(db)
    if match_type:
        conn.execute("ALTER TABLE verified_ground_truth ADD COLUMN match_type TEXT")
        conn.execute("UPDATE verified_ground_truth SET match_type = ?", (match_type,))
    conn.commit()
    conn.close()
    report = evaluate_store(db)
    version = tuple(report["version"][n] for n in ("tp", "pred", "gt"))
    assert version == ((int(named == "0.8.20"), 1, 1) if is_judged else (0, 0, 0))
    # The same code comes from the same compiler, whatever its version.
    assert tuple(report["compiler"][n] for n in ("tp", "pred", "gt")) == (1, 1, 1)


def test_custom_errors_scored_without_builtins():
    abi = [_error("Paused"), _error("NotOwner", "address"), {"type": "error", "name": ""}]
    analysis = {
        "symbolic": {
            "revert_selectors": [
                _selector("Paused()").upper().replace("0X", "0x"),
                _selector("Error(string)"),
                _selector("Panic(uint256)"),
                "0xdeadbeef",
                None,
            ]
        }
    }
    result, _ = evaluate_contract(abi, analysis)
    assert (result.gt_errors, result.pred_errors, result.tp_errors) == (2, 2, 1)
    assert result.missed_errors == [f"{_selector('NotOwner(address)')} (NotOwner(address))"]
    assert result.extra_errors == ["0xdeadbeef"]
    assert result.attainable_errors is None and result.attainable_events is None


@pytest.mark.parametrize(
    "analysis", [None, {}, {"symbolic": None}, {"symbolic": {"revert_selectors": "0xdeadbeef"}}]
)
def test_custom_errors_tolerate_malformed_analysis(analysis):
    result, _ = evaluate_contract([_error("Paused")], analysis)
    assert (result.gt_errors, result.pred_errors, result.tp_errors) == (1, 0, 0)


# Paused() is 0x9e87fac8, so solc may drop its three trailing zero bits.
@pytest.mark.parametrize(
    ("code", "attainable"),
    [
        ("639e87fac860e01b", 1),  # PUSH4 selector, SHL 224
        ("6313d0ff5960e31b", 1),  # PUSH4 selector >> 3, SHL 227
        ("7f9e87fac8" + "00" * 28, 1),  # PUSH32, left-aligned
        ("00fe9e87fac8" + "00" * 28, 1),  # data section, loaded with CODECOPY
        ("6313d0ff5860e31b", 0),  # another constant
        ("629e87fa60c81b", 0),  # only part of the selector
        ("63", 0),  # truncated PUSH
        ("", 0),
    ],
)
def test_attainable_errors_by_encoding(code, attainable):
    result, _ = evaluate_contract([_error("Paused")], {}, code=bytes.fromhex(code))
    assert result.attainable_errors == attainable


def test_data_section_idiom_is_attainable_without_a_push():
    path = "idioms/codegen/solc-data-section-constants.toml"
    idiom = tomllib.loads(
        (Path(__file__).resolve().parents[2] / "corpus" / path).read_text(encoding="utf-8")
    )
    reproduction = idiom["reproduction"]
    code = parse_code(reproduction["runtime"])
    [signature] = reproduction["events"]
    topic = bytes.fromhex(keccak256_hex(signature)[2:])
    assert topic not in {immediate for _, immediate in instructions(code)}
    abi = [{"type": "event", "name": "Moved", "inputs": [{"type": "address"}, {"type": "uint256"}]}]
    result, _ = evaluate_contract(abi, {}, code=code)
    assert (result.tp_events, result.attainable_events) == (0, 1)


PAUSED = "9e87fac8"
OWN_CODE = "5f355f5500"  # five instructions: PUSH0 CALLDATALOAD PUSH0 SSTORE STOP


@pytest.mark.parametrize(
    ("own", "data", "attainable"),
    [
        ("", "fe63" + PAUSED + "60e01b", 0),  # a deployed contract has it as PUSH4
        ("", "fe7f" + PAUSED + "00" * 28, 0),  # or left-aligned as PUSH32
        ("", "fe6313d0ff5960e31b", 0),  # or without its trailing zero bits
        ("", "fe" + PAUSED + "00" * 28, 1),  # a constant for CODECOPY
        ("", PAUSED + "00" * 28, 1),  # the same without a separator, as Solar writes it
        ("", "fe63" + PAUSED + "00" + PAUSED + "00" * 28, 1),  # both, the constant last
        ("63" + PAUSED + "50", "fe", 1),  # the own code has it
        ("63" + PAUSED + "50", "fe63" + PAUSED, 1),
    ],
)
def test_code_of_deployed_contracts_makes_nothing_attainable(own, data, attainable):
    code = bytes.fromhex(own + OWN_CODE + data)
    known = {"code": code, "own_instructions": 5 + (2 if own else 0)}
    result, _ = evaluate_contract([_error("Paused")], {}, **known)
    assert result.attainable_errors == attainable
    # Where the own code ends is not always known. Then nothing is ruled out.
    result, _ = evaluate_contract([_error("Paused")], {}, code=code)
    assert result.attainable_errors == 1


def test_attainable_never_falls_below_what_was_found():
    analysis = {"symbolic": {"revert_selectors": [_selector("Paused()")]}}
    result, _ = evaluate_contract([_error("Paused")], analysis, code=b"\x00")
    assert result.tp_errors == result.attainable_errors == 1


@pytest.mark.parametrize(
    ("compiler", "version", "declared", "unlistable"),
    [
        ("solc", "0.5.17+commit.d19bba13", False, 1),
        ("solc", "0.8.3+commit.8d00100c", False, 1),
        ("solc", "v0.8.3", False, 1),
        ("", "0.8.3", False, 1),
        # `error` exists from here on, so the ABI would list it.
        ("solc", "0.8.4+commit.c7e474f2", False, 0),
        ("solc", "0.8.28", False, 0),
        ("solc", "0.10.0", False, 0),
        ("solc", "0.8", False, 0),
        # An ABI that lists errors can list this one too, whatever the version says.
        ("solc", "0.8.3", True, 0),
        ("vyper", "0.3.10", False, 0),
        ("solc", "unknown", False, 0),
        ("solc", None, False, 0),
    ],
)
def test_errors_that_an_old_abi_cannot_list(compiler, version, declared, unlistable):
    analysis = {"symbolic": {"revert_selectors": [_selector("Paused()"), _selector("Extra()")]}}
    abi = [_error("Paused")] if declared else []
    if not declared:
        analysis["symbolic"]["revert_selectors"].pop()
    result, _ = evaluate_contract(abi, analysis, compiler=compiler, compiler_version=version)
    assert result.unlistable_errors == unlistable
    assert len(result.extra_errors) == 1  # still reported as extra


def test_store_reports_precision_with_and_without_unlistable_errors(tmp_path):
    found = {"symbolic": {"revert_selectors": [_selector("Paused()")]}}
    wrong = {"symbolic": {"revert_selectors": [_selector("Paused()"), _selector("Wrong()")]}}
    db = tmp_path / "eval.db"
    rows = [
        ("0x01", "Old", "0.5.17", [], found),
        ("0x02", "New", "0.8.20", [_error("Paused")], wrong),
    ]
    _create_eval_db(db, rows)
    report = evaluate_store(db)
    errors = report["errors"]
    assert (errors["tp"], errors["pred"], errors["precision"]) == (1, 3, 0.3333)
    assert (errors["unlistable"], errors["listable_precision"]) == (1, 0.5)
    assert "P=0.5000 without 1 from" in format_eval_summary(report)


def test_store_reports_attainable_recall_only_with_all_bytecode(tmp_path):
    topic = keccak256_hex("Ping()")
    abi = [{"type": "event", "name": n, "inputs": []} for n in ("Ping", "NeverEmitted")]
    found = {"dispatch": {"events": [{"topic0": topic}]}}
    db = tmp_path / "eval.db"
    _create_eval_db(db, [("0x01", "A", "0.8.20", abi, found), ("0x02", "B", "0.8.20", abi, {})])
    events = evaluate_store(db)["events"]
    assert events["recall"] == 0.25 and "attainable" not in events

    conn = sqlite3.connect(db)
    conn.execute("ALTER TABLE bytecodes ADD COLUMN bytecode_zstd BLOB")
    blob = zstandard.ZstdCompressor(write_content_size=False).compress(
        bytes.fromhex("7f" + topic[2:] + "5f5fa1")
    )
    conn.execute("UPDATE bytecodes SET bytecode_zstd = ? WHERE codehash = '0x01'", (blob,))
    conn.commit()
    assert "attainable" not in evaluate_store(db)["events"]

    conn.execute("UPDATE bytecodes SET bytecode_zstd = ?", (blob,))
    conn.commit()
    conn.close()
    report = evaluate_store(db)
    assert report["events"]["attainable"] == 2
    assert report["events"]["attainable_recall"] == 0.5
    assert report["by_stratum"]["solidity 0.8"]["events"] == report["events"]


def test_stored_bytecode_that_expands_beyond_any_code_is_refused(tmp_path):
    db = tmp_path / "eval.db"
    _create_eval_db(db, [("0x01", "A", "0.8.20", [], {})])
    conn = sqlite3.connect(db)
    conn.execute("ALTER TABLE bytecodes ADD COLUMN bytecode_zstd BLOB")
    for length, refused in ((1 << 20, False), ((1 << 20) + 1, True), (1 << 28, True)):
        blob = zstandard.ZstdCompressor().compress(bytes(length))
        conn.execute("UPDATE bytecodes SET bytecode_zstd = ?", (blob,))
        conn.commit()
        if refused:
            with pytest.raises(ValueError, match="longer than 1048576 bytes"):
                evaluate_store(db)
        else:
            evaluate_store(db)
    conn.close()


def test_llm_config_defaults(monkeypatch):
    from evm_atlas.llm import DEFAULT_OPENAI_BASE_URL, resolve_llm_config

    for key in (
        "EVM_ATLAS_LLM_PROVIDER",
        "EVM_ATLAS_LLM_URL",
        "EVM_ATLAS_LLM_MODEL",
        "EVM_ATLAS_LLM_API_KEY",
        "OPENAI_API_KEY",
        "OPENROUTER_API_KEY",
    ):
        monkeypatch.delenv(key, raising=False)

    cfg = resolve_llm_config()
    assert cfg["provider"] == "openai"
    assert cfg["base_url"] == DEFAULT_OPENAI_BASE_URL
    assert cfg["model"] is None
    assert cfg["api_key"] is None


@pytest.mark.parametrize(
    ("compiler", "version", "stratum"),
    [
        ("solar", "0.8.39+commit.a849fe3d.solar.0.3.1", "solar 0.8"),
        ("", "0.8.39+commit.a849fe3d.solar.0.3.1", "solar 0.8"),
        ("fe", "26.1.0", "fe 26.1"),
        ("solc", "0.1.6+commit.d41f8b7c", "solidity 0.1"),
        # "fe" in a commit hash does not make it Fe.
        ("solc", "0.8.20+commit.fe1dfe1d", "solidity 0.8"),
        ("", "0.8.20+commit.fe1dfe1d", "solidity 0.8"),
        ("vyper", "0.5.0b1+commit.577d2534", "vyper 0.5"),
    ],
)
def test_compilers_are_not_mixed_up(compiler, version, stratum):
    assert compiler_stratum(version, compiler) == stratum
    # Solar has a pipeline of its own, whatever the setting for solc says.
    via_ir = f"{stratum} via-ir" if stratum.startswith("solidity") else stratum
    assert compiler_stratum(version, compiler, True) == via_ir


@pytest.mark.parametrize(
    ("version", "stratum"),
    [
        # Tried: 0.4.26 makes the same code with and without `viaIR`, 0.5.17 to 0.7.4 refuse the setting.
        ("0.4.26+commit.4563c3fc", "solidity 0.4"),
        ("0.4.11+commit.68ef5810", "solidity 0.4"),
        ("0.7.6+commit.7338295f", "solidity 0.7 via-ir"),
        ("0.9.0+commit.0a1b2c3d", "solidity 0.9 via-ir"),
    ],
)
def test_a_setting_that_the_compiler_ignores_makes_no_stratum(version, stratum):
    assert compiler_stratum(version, "solc", True) == stratum


@pytest.mark.parametrize(
    ("compiler", "version", "implied"),
    [
        ("solc", "0.1.6+commit.d41f8b7c", True),
        ("solc", "0.3.6-nightly.2016.8.15+commit.868a167", True),
        ("", "0.2.2", True),
        ("solc", "0.4.0+commit.acd334c9", False),
        ("solc", "0.10.0", False),
        ("solc", "unknown", False),
        ("solc", None, False),
        ("vyper", "0.1.0-beta.16+commit.5e4a94a", False),
        ("solar", "0.3.0", False),
    ],
)
def test_solc_before_0_4_accepted_ether_by_default(compiler, version, implied):
    old = {"type": "function", "name": "get", "inputs": [], "outputs": [], "constant": True}
    said = {**old, "name": "refuse", "payable": False}
    event = {"type": "event", "name": "E", "inputs": []}
    abi = [old, said, event]
    analysis = {
        "dispatch": {
            "has_fallback_or_receive": True,
            "functions": [
                {"selector": _selector("get()"), "mutability": "payable"},
                {"selector": _selector("refuse()"), "mutability": "view"},
            ],
        }
    }
    # `PUSH1 0x34` has the byte of `CALLVALUE`, and does not ask for the value.
    result, confusion = evaluate_contract(
        abi, analysis, compiler=compiler, compiler_version=version, code=bytes.fromhex("603400")
    )
    assert confusion["view"] == ({"view": 1} if implied else {"payable": 1, "view": 1})
    assert (result.mut_exact, result.unlabelled_functions) == (1 + implied, 0)
    # Its ABI cannot list a fallback, so a reported one is neither right nor wrong.
    assert (result.gt_fallback, result.pred_fallback) == (0, int(not implied))
    assert "payable" not in old
    assert with_implied_payable(abi, version, compiler)[2] is event
    assert [with_implied_payable(abi, version, compiler) is abi] == [not implied]
    assert with_implied_payable(None, version, compiler) is None
    assert with_implied_payable([None, old], version, compiler)[0] is None


@pytest.mark.parametrize("label", ["payable", "nonpayable", "view"])
@pytest.mark.parametrize("code", [bytes.fromhex("3415600557005b00"), None])
def test_an_old_abi_does_not_say_which_functions_refuse_ether(code, label):
    old = {"type": "function", "name": "get", "inputs": [], "outputs": [], "constant": True}
    said = {**old, "name": "refuse", "payable": False}
    labels = {"get()": label, "refuse()": "payable"}
    functions = [{"selector": _selector(sig), "mutability": m} for sig, m in labels.items()]

    def score(version):
        return evaluate_contract(
            [old, said], {"dispatch": {"functions": functions}}, compiler_version=version, code=code
        )

    result, confusion = score("0.3.6")
    # Whatever the engine says is neither right nor wrong. It still is where the ABI tells.
    assert confusion == {"view": {"payable": 1}}
    assert (result.mut_checked, result.mut_exact, result.unlabelled_functions) == (1, 0, 1)
    assert result.wrong_mutability == [f"{_selector('refuse()')} payable for view"]
    assert (result.tp_selectors, result.gt_selectors) == (2, 2)
    # Since 0.4.0 a function has to say that it takes ether.
    result, _ = score("0.4.0")
    assert (result.mut_checked, result.mut_exact) == (2, label == "view")
    assert result.unlabelled_functions == 0


@pytest.mark.parametrize(
    ("silent", "labelled", "is_published", "is_counted"),
    [(6, 4, False, True), (6, 5, True, True), (4, 6, True, False), (0, 6, True, False)],
)
def test_blind_eval_hides_the_labels_of_few_contracts(
    tmp_path, silent, labelled, is_published, is_counted
):
    db = tmp_path / "holdout.db"
    mark_split(db, "holdout")
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE bytecodes (codehash, analysis_json, bytecode_zstd)")
    conn.execute(
        "CREATE TABLE verified_ground_truth"
        " (codehash, contract_name, compiler, compiler_version, abi_json)"
    )
    abi = [{"type": "function", "name": "get", "inputs": [], "outputs": [], "constant": True}]
    functions = [{"selector": _selector("get()"), "mutability": "payable"}]
    for n in range(silent + labelled):
        code = zstandard.compress(b"\x34\x00" if n < silent else b"\x33\x00")
        analysis = json.dumps({"dispatch": {"functions": functions}})
        conn.execute("INSERT INTO bytecodes VALUES (?, ?, ?)", (hex(n), analysis, code))
        truth = (hex(n), "Name", "solc", "0.3.6", json.dumps(abi))
        conn.execute("INSERT INTO verified_ground_truth VALUES (?, ?, ?, ?, ?)", truth)
    conn.commit()
    conn.close()
    report = evaluate_store(db)
    for scores in (report, report["by_stratum"]["solidity 0.3"]):
        labels = scores["mutability"]
        assert labels["checked"] == labels["exact"] == (labelled if is_published else 0)
        assert bool(scores["mutability_confusion"]) is is_published
        assert labels.get("unlabelled") == (silent if is_counted else None)


@pytest.mark.parametrize(
    ("declared", "strictest", "reported", "wrong"),
    [
        # The getter of a constant is always declared `view`.
        ("view", ["pure", ""], "pure", None),
        ("view", ["pure", ""], "view", "view for pure (solc)"),
        ("nonpayable", ["view", "check"], "view", None),
        ("nonpayable", ["view", "check"], "nonpayable", "nonpayable for view (solc)"),
        # A label that is too strict is the dangerous kind.
        ("nonpayable", ["nonpayable", "check"], "view", "view for nonpayable (solc)"),
        ("nonpayable", ["view", "check"], "pure", "pure for view (solc)"),
        # Here another function or the language refuses `pure`, so nobody knows about the body.
        ("view", ["view", "override"], "pure", "pure is unproven"),
        ("view", ["view", "immutable"], "pure", "pure is unproven"),
        ("nonpayable", ["nonpayable", "override"], "view", "view is unproven"),
        ("view", ["view", "immutable"], "view", None),
        ("view", ["view", "immutable"], "nonpayable", "nonpayable for view (solc)"),
        ("view", ["view", "override"], "payable", "payable for view (solc)"),
        ("view", ["view", "override"], "unknown", "unknown for view (solc)"),
        # Whether a function takes ether is not what the check is about.
        ("payable", ["pure", ""], "payable", None),
        ("payable", ["pure", ""], "pure", "pure for payable"),
        ("view", None, "view", None),
        ("view", None, "pure", "pure for view"),
    ],
)
def test_the_strictest_label_outranks_the_declared_one(declared, strictest, reported, wrong):
    abi = [{"type": "function", "name": "get", "inputs": [], "stateMutability": declared}]
    selector = _selector("get()")
    analysis = {"dispatch": {"functions": [{"selector": selector, "mutability": reported}]}}
    known = {selector: strictest} if strictest else None
    result, confusion = evaluate_contract(abi, analysis, strictest_labels=known)
    assert result.wrong_mutability == ([f"{selector} {wrong}"] if wrong else [])
    if wrong and "unproven" in wrong:
        assert (result.mut_checked, result.mut_exact, result.mut_by_compiler) == (0, 0, 0)
        assert (result.unproven_mutability, confusion) == (1, {})
        return
    assert (result.mut_checked, result.mut_exact) == (1, int(wrong is None))
    assert result.mut_by_compiler == int(strictest is not None and declared != "payable")
    expected = wrong.split(" for ")[1].split(" ")[0] if wrong else reported
    assert (result.unproven_mutability, confusion) == (0, {expected: {reported: 1}})
