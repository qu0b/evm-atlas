"""Reverse-engineering ground-truth evaluation loop.

Scores `evm-re` predictions stored in SQLite against verified Sourcify ABIs:
- 4-byte function selector precision, recall, and F1
- 32-byte event topic0 precision, recall, and F1
- Function state-mutability accuracy
- Per-contract failure taxonomy to guide the next `evm-re` improvement pass
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from Crypto.Hash import keccak


def keccak256_hex(text: str) -> str:
    k = keccak.new(digest_bits=256)
    k.update(text.encode("utf-8"))
    return "0x" + k.hexdigest()


def canonical_abi_type(param: dict[str, Any]) -> str:
    t = param["type"]
    if t.startswith("tuple"):
        suffix = t[len("tuple") :]
        inner = ",".join(canonical_abi_type(c) for c in param.get("components", []))
        return f"({inner}){suffix}"
    return t


def abi_signature(item: dict[str, Any]) -> str:
    args = ",".join(canonical_abi_type(p) for p in item.get("inputs", []))
    return f"{item['name']}({args})"


def normalize_abi_mutability(item: dict[str, Any]) -> str:
    if "stateMutability" in item:
        return item["stateMutability"].lower()
    if item.get("payable"):
        return "payable"
    if item.get("constant"):
        return "view"
    return "nonpayable"


@dataclass
class ContractEvalResult:
    codehash: str
    contract_name: str
    compiler_version: str
    gt_selectors: int
    pred_selectors: int
    tp_selectors: int
    missed_selectors: list[str] = field(default_factory=list)
    extra_selectors: list[str] = field(default_factory=list)
    gt_events: int = 0
    pred_events: int = 0
    tp_events: int = 0
    mut_checked: int = 0
    mut_exact: int = 0


def evaluate_store(db_path: Path) -> dict[str, Any]:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            """
            SELECT gt.codehash, gt.contract_name, gt.compiler_version, gt.abi_json, b.analysis_json
            FROM verified_ground_truth gt
            JOIN bytecodes b ON b.codehash = gt.codehash
            """
        ).fetchall()
    finally:
        conn.close()

    results: list[ContractEvalResult] = []
    tot_tp_s = tot_gt_s = tot_pred_s = 0
    tot_tp_e = tot_gt_e = tot_pred_e = 0
    tot_mut_checked = tot_mut_exact = 0

    for row in rows:
        abi = json.loads(row["abi_json"])
        analysis = json.loads(row["analysis_json"])

        gt_fn_map: dict[str, tuple[str, str]] = {}
        gt_ev_map: dict[str, str] = {}

        for item in abi:
            kind = item.get("type")
            if kind == "function":
                sig = abi_signature(item)
                sel = keccak256_hex(sig)[:10]
                gt_fn_map[sel] = (sig, normalize_abi_mutability(item))
            elif kind == "event" and not item.get("anonymous", False):
                sig = abi_signature(item)
                topic0 = keccak256_hex(sig)
                gt_ev_map[topic0] = sig

        pred_fn_map: dict[str, str] = {
            f["selector"].lower(): f["mutability"].lower()
            for f in analysis["dispatch"]["functions"]
        }
        pred_ev_set = {e["topic0"].lower() for e in analysis["dispatch"]["events"]}

        gt_s_set = set(gt_fn_map.keys())
        pred_s_set = set(pred_fn_map.keys())
        tp_s = gt_s_set & pred_s_set

        gt_e_set = set(gt_ev_map.keys())
        tp_e = gt_e_set & pred_ev_set

        mut_checked = len(tp_s)
        mut_exact = sum(1 for sel in tp_s if pred_fn_map[sel] == gt_fn_map[sel][1])

        tot_tp_s += len(tp_s)
        tot_gt_s += len(gt_s_set)
        tot_pred_s += len(pred_s_set)
        tot_tp_e += len(tp_e)
        tot_gt_e += len(gt_e_set)
        tot_pred_e += len(pred_ev_set)
        tot_mut_checked += mut_checked
        tot_mut_exact += mut_exact

        missed = [f"{sel} ({gt_fn_map[sel][0]})" for sel in sorted(gt_s_set - pred_s_set)]
        extra = sorted(pred_s_set - gt_s_set)

        results.append(
            ContractEvalResult(
                codehash=row["codehash"],
                contract_name=row["contract_name"] or "Unknown",
                compiler_version=row["compiler_version"] or "unknown",
                gt_selectors=len(gt_s_set),
                pred_selectors=len(pred_s_set),
                tp_selectors=len(tp_s),
                missed_selectors=missed,
                extra_selectors=extra,
                gt_events=len(gt_e_set),
                pred_events=len(pred_ev_set),
                tp_events=len(tp_e),
                mut_checked=mut_checked,
                mut_exact=mut_exact,
            )
        )

    def prf(tp: int, pred: int, gt: int) -> dict[str, float]:
        p = tp / pred if pred else 1.0
        r = tp / gt if gt else 1.0
        f1 = (2 * p * r / (p + r)) if (p + r) else 0.0
        return {"precision": round(p, 4), "recall": round(r, 4), "f1": round(f1, 4)}

    return {
        "contracts_evaluated": len(results),
        "selectors": {
            "tp": tot_tp_s,
            "pred": tot_pred_s,
            "gt": tot_gt_s,
            **prf(tot_tp_s, tot_pred_s, tot_gt_s),
        },
        "events": {
            "tp": tot_tp_e,
            "pred": tot_pred_e,
            "gt": tot_gt_e,
            **prf(tot_tp_e, tot_pred_e, tot_gt_e),
        },
        "mutability": {
            "exact": tot_mut_exact,
            "checked": tot_mut_checked,
            "accuracy": round(tot_mut_exact / tot_mut_checked, 4) if tot_mut_checked else 0.0,
        },
        "per_contract": [r.__dict__ for r in results],
    }
