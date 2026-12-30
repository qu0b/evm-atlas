"""CLI entrypoint for Python orchestration (`evm-atlas-py`)."""

from __future__ import annotations

import argparse
import asyncio
import json
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from functools import partial
from pathlib import Path
from typing import Any

from .activity_truth import DEFAULT_BLOCKS, evaluate_activity, sample_active
from .behavior_truth import evaluate_behavior
from .call_truth import evaluate_calls, trace_calls
from .called_activity import trace_activity
from .code_truth import OPERATIONS
from .compare import compare_engines, format_comparison
from .compile_rate import measure_compile_rate
from .compiler_inputs import fetch_sources, read_input
from .cost import COMMANDS, DEFAULT_TIMEOUT_SECONDS, measure_costs
from .created import DEFAULT_BLOCKS as CREATED_BLOCKS
from .created import sample_created
from .dispatch_truth import evaluate_dispatch
from .eval_loop import abi_names, evaluate_store, fresh_catalog
from .flow_truth import evaluate_flow, find_scorer, trace_flow
from .generated import generate_catalog, load_compiler
from .layout_truth import refine_layouts
from .llm import batch_lift_contracts, check_llm_status, diagnose_eval_failures
from .mutability_truth import evaluate_mutability, load_releases, refine_labels
from .older_layouts import FIRST_WITH_TREE
from .proxy_truth import evaluate_proxies
from .recompiled import recompile_catalog
from .regression_suite import write_suite
from .rpc import ArchiveRpcClient
from .sampling import (
    DEFAULT_QUOTAS,
    PROXY_QUOTAS,
    SourcifyExport,
    check_split,
    sample_catalog,
)
from .source_truth import evaluate_sources
from .sourcify import bootstrap_from_sourcify, find_rust_cli
from .split import SPLITS, BlindCatalogError
from .storage_truth import KINDS
from .type_truth import evaluate_types

MAX_BLOCK_RANGE = 100_000
_CORPUS_DIR = Path(__file__).resolve().parents[2] / "corpus"
GOLDEN_DIR = _CORPUS_DIR / "golden"
GENERATED_DIR = _CORPUS_DIR / "generated"


def parse_quota(raw: str) -> tuple[str, int]:
    stratum, sep, count = raw.rpartition("=")
    if not sep or not stratum or not count.isdigit():
        raise argparse.ArgumentTypeError(f"expected 'STRATUM=COUNT', got {raw!r}")
    return stratum, int(count)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="evm-atlas-py",
        description="Orchestration, Sourcify ground-truth bootstrap, and eval harness for evm-atlas",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_rpc = sub.add_parser(
        "rpc-check", help="Check connectivity to the configured Ethereum RPC endpoint"
    )
    p_rpc.add_argument(
        "--rpc", default=None, help="RPC URL (defaults to ETH_RPC_URL or http://127.0.0.1:8545)"
    )
    p_rpc.add_argument("--json", action="store_true")

    p_boot = sub.add_parser(
        "bootstrap-sourcify",
        help="Fetch verified contracts from Sourcify v2, analyze via evm-re, and store ground truth",
    )
    p_boot.add_argument("--db", type=Path, default=Path("../data/atlas.db"))
    p_boot.add_argument("--rpc", default=None)
    p_boot.add_argument("--no-rpc", action="store_true")
    p_boot.add_argument("--addresses", nargs="+", required=True)

    p_sync = sub.add_parser(
        "sync-blocks",
        help="Scan a range of mainnet blocks for new top-level contract deployments via archive RPC",
    )
    p_sync.add_argument("--from-block", type=int, required=True)
    p_sync.add_argument("--to-block", type=int, required=True)
    p_sync.add_argument("--db", type=Path, default=Path("../data/atlas.db"))
    p_sync.add_argument("--rpc", default=None)
    p_sync.add_argument("--json", action="store_true")

    p_eval = sub.add_parser(
        "eval",
        help="Score recovered selectors, events, errors, mutability, and storage slots",
    )
    p_eval.add_argument("--db", type=Path, default=Path("../data/atlas.db"))
    p_eval.add_argument("--json", action="store_true")

    p_compare = sub.add_parser(
        "compare",
        help="Let two engine builds analyze the same contracts; exit 1 if anything got worse",
    )
    p_compare.add_argument(
        "--before", type=Path, required=True, help="The other `evm-atlas` binary"
    )
    p_compare.add_argument("--after", type=Path, help="Default: the binary of this checkout")
    p_compare.add_argument("--db", type=Path, nargs="+", action="extend", required=True)
    p_compare.add_argument(
        "--scorers",
        type=Path,
        nargs=2,
        metavar=("BEFORE", "AFTER"),
        default=(),
        help="The `evm-eval` of both builds. Without them, no inferred type is judged",
    )
    p_compare.add_argument("--json", action="store_true")

    p_sample = sub.add_parser(
        "sample-catalog",
        help="Randomly sample verified mainnet contracts into a dev or blind holdout catalog",
    )
    p_sample.add_argument("--db", type=Path, required=True)
    p_sample.add_argument("--split", choices=SPLITS, required=True)
    p_sample.add_argument(
        "--exclude-db",
        type=Path,
        nargs="+",
        action="extend",
        required=True,
        help="The other split's catalog(s); their contracts and clones are never sampled",
    )
    p_sample.add_argument("--golden", type=Path, default=GOLDEN_DIR)
    p_sample.add_argument(
        "--quota",
        type=parse_quota,
        action="append",
        metavar="STRATUM=COUNT",
        help="Total contracts wanted per stratum, e.g. 'solidity 0.8 via-ir=35' (repeatable)",
    )
    p_sample.add_argument(
        "--proxies",
        action="store_true",
        help="Keep only contracts that behave as proxies when called (see proxy-eval)",
    )
    p_sample.add_argument(
        "--ranges",
        type=int,
        default=None,
        help="Draw from this many random 1M-row ranges of the Sourcify export instead of all",
    )
    p_sample.add_argument("--rpc", default=None)

    p_check = sub.add_parser(
        "check-split",
        help="Exit 1 if a catalog shares contracts or clones with other catalogs, or has damaged code",
    )
    p_check.add_argument("--db", type=Path, required=True)
    p_check.add_argument("--against", type=Path, nargs="+", action="extend", required=True)
    p_check.add_argument("--golden", type=Path, default=GOLDEN_DIR)

    p_compile = sub.add_parser(
        "compile-rate",
        help="Measure how often emitted Solidity compiles, and score the ABI it declares",
    )
    p_compile.add_argument("--db", type=Path, default=Path("../data/atlas.db"))
    p_compile.add_argument("--solc", default="solc")
    p_compile.add_argument("--no-sigs", action="store_true")

    p_proxy = sub.add_parser(
        "proxy-eval", help="Score proxy detection against calls traced on an archive RPC"
    )
    p_proxy.add_argument("--db", type=Path, default=Path("../data/atlas.db"))
    p_proxy.add_argument("--rpc", default=None)

    p_active = sub.add_parser(
        "sample-active",
        help="Add all code that ran in random blocks, and what it was seen doing, to a catalog",
    )
    p_active.add_argument("--db", type=Path, required=True)
    p_active.add_argument("--split", choices=SPLITS, required=True)
    p_active.add_argument("--exclude-db", type=Path, nargs="+", action="extend", required=True)
    p_active.add_argument("--golden", type=Path, default=GOLDEN_DIR)
    p_active.add_argument("--blocks", type=int, default=DEFAULT_BLOCKS)
    p_active.add_argument("--rpc", default=None, help="Needs debug_traceBlockByNumber")

    p_created = sub.add_parser(
        "sample-created",
        help="Add the code that random blocks created, verified or not, to a catalog",
    )
    p_created.add_argument("--db", type=Path, required=True)
    p_created.add_argument("--split", choices=SPLITS, required=True)
    p_created.add_argument("--exclude-db", type=Path, nargs="+", action="extend", required=True)
    p_created.add_argument("--golden", type=Path, default=GOLDEN_DIR)
    p_created.add_argument("--blocks", type=int, default=CREATED_BLOCKS)
    p_created.add_argument("--rpc", default=None, help="Needs trace_block")

    p_activity = sub.add_parser(
        "activity-eval",
        help="Score analyses against activity stored by sample-active or trace-activity",
    )
    p_activity.add_argument("--db", type=Path, required=True)

    p_trace_activity = sub.add_parser(
        "trace-activity",
        help="Call the functions of a catalog's contracts, and store what they do for activity-eval",
    )
    p_trace_activity.add_argument("--db", type=Path, required=True)
    p_trace_activity.add_argument(
        "--contracts", type=int, default=240, help="How many, spread over compilers"
    )
    p_trace_activity.add_argument("--block", type=int, default=None)
    p_trace_activity.add_argument(
        "--rpc", default=None, help="Needs debug_traceCall with overrides"
    )
    p_trace_activity.add_argument("--solc", default="solc", help="For the types in skeletons")
    p_trace_activity.add_argument(
        "--steered",
        action="store_true",
        help="Lead each function through its conditions too, like behavior-eval. Takes several times as long",
    )
    p_trace_activity.add_argument("--no-sigs", action="store_true")
    p_trace_activity.add_argument("--jobs", type=int, default=4)

    p_trace_flow = sub.add_parser(
        "trace-flow", help="Add the jumps that calls took to a catalog made by sample-active"
    )
    p_trace_flow.add_argument("--db", type=Path, required=True)
    p_trace_flow.add_argument("--rpc", default=None, help="Needs debug_traceBlockByNumber")

    p_flow = sub.add_parser(
        "flow-eval",
        help="Score the code that the engine reaches against the jumps stored by trace-flow",
    )
    p_flow.add_argument("--db", type=Path, required=True)
    p_flow.add_argument("--jobs", type=int, default=4)

    p_types = sub.add_parser(
        "type-eval",
        help="Score the types that the engine infers for parameters and results against ABIs",
    )
    p_types.add_argument("--db", type=Path, required=True)
    p_types.add_argument("--jobs", type=int, default=4)

    p_trace_calls = sub.add_parser(
        "trace-calls", help="Add the data of calls to a catalog made by sample-active"
    )
    p_trace_calls.add_argument("--db", type=Path, required=True)
    p_trace_calls.add_argument("--rpc", default=None, help="Needs debug_traceBlockByNumber")

    p_calls = sub.add_parser(
        "call-eval",
        help="Check the types that skeletons declare against the data stored by trace-calls",
    )
    p_calls.add_argument("--db", type=Path, required=True)
    p_calls.add_argument("--solc", default="solc")
    p_calls.add_argument("--no-sigs", action="store_true")
    p_calls.add_argument("--jobs", type=int, default=4)
    p_calls.add_argument(
        "--fresh",
        action="store_true",
        help="Re-analyze a private copy with this checkout's evm-atlas binary first",
    )

    p_behavior = sub.add_parser(
        "behavior-eval",
        help="Run the function bodies in skeletons next to the original code, on mainnet state",
    )
    p_behavior.add_argument(
        "--db",
        type=Path,
        required=True,
        help="From sample-active (repeats real calls), sample-catalog (calls made from the ABI), or "
        "sample-created (calls made from the skeleton)",
    )
    p_behavior.add_argument(
        "--contracts",
        type=int,
        default=240,
        help="How many without traced calls, spread over compilers",
    )
    p_behavior.add_argument(
        "--block", type=int, default=None, help="For those; the report names the one used"
    )
    p_behavior.add_argument("--rpc", default=None, help="Needs debug_traceCall with overrides")
    p_behavior.add_argument("--solc", default="solc")
    p_behavior.add_argument("--no-sigs", action="store_true")
    p_behavior.add_argument("--jobs", type=int, default=4)
    p_behavior.add_argument(
        "--fresh",
        action="store_true",
        help="Re-analyze a private copy with this checkout's evm-atlas binary first",
    )

    p_dispatch = sub.add_parser(
        "dispatch-eval",
        help="Call the functions that an ABI does not list, or that were missed, to see if they exist",
    )
    p_dispatch.add_argument("--db", type=Path, required=True)
    p_dispatch.add_argument(
        "--contracts",
        type=int,
        default=240,
        help="How many of those without an ABI, spread over compilers; others are all judged",
    )
    p_dispatch.add_argument("--block", type=int, default=None)
    p_dispatch.add_argument("--rpc", default=None, help="Needs debug_traceCall with overrides")
    p_dispatch.add_argument(
        "--fresh",
        action="store_true",
        help="Re-analyze a private copy with this checkout's evm-atlas binary first",
    )

    p_sources = sub.add_parser(
        "source-eval",
        help="Look for events, errors, and slots that solc does not list in the contract's sources",
    )
    p_sources.add_argument("--db", type=Path, required=True)

    p_mutability = sub.add_parser(
        "mutability-eval",
        help="Compare `view` and `pure` to the strictest labels that solc accepts for the sources",
    )
    p_mutability.add_argument(
        "--db", type=Path, required=True, help="A catalog that `refine-labels` has seen"
    )

    p_labels = sub.add_parser(
        "refine-labels",
        help="Store the strictest `view` or `pure` that solc accepts for each function of a catalog",
    )
    p_labels.add_argument("--db", type=Path, required=True)
    p_labels.add_argument(
        "--solc", nargs="+", required=True, help="Binaries, one for each release from 0.4.17 on"
    )
    p_labels.add_argument("--jobs", type=int, default=4)

    p_cost = sub.add_parser(
        "cost-eval", help="Measure CPU time and memory per contract, and count crashes"
    )
    p_cost.add_argument("--db", type=Path, required=True)
    p_cost.add_argument(
        "--baseline", type=Path, help="evm-atlas binary of another build to measure alongside"
    )
    p_cost.add_argument("--jobs", type=int, default=4)
    p_cost.add_argument(
        "--timeout", type=float, default=DEFAULT_TIMEOUT_SECONDS, help="Seconds per contract"
    )
    p_cost.add_argument(
        "--command", choices=COMMANDS, default="analyze", help="`emit` also writes the skeleton"
    )

    p_generate = sub.add_parser(
        "generate-catalog",
        help="Fill a dev catalog with random Solidity and Vyper compiled with random settings",
    )
    p_generate.add_argument("--db", type=Path, required=True)
    p_generate.add_argument("--count", type=int, default=300)
    p_generate.add_argument(
        "--rare-settings",
        action="store_true",
        help="Also draw solc settings that hardly any contract uses, such as the SSA code generator",
    )
    only = p_generate.add_mutually_exclusive_group()
    only.add_argument(
        "--sizes",
        action="store_const",
        const="sizes",
        dest="only",
        help="Only functions that do something else at certain sizes, each next to one that does not",
    )
    only.add_argument(
        "--flags",
        action="store_const",
        const="flags",
        dest="only",
        help="Only functions that use a small number, each next to one that uses a flag in that way",
    )

    p_names = sub.add_parser(
        "abi-names",
        help="Print the signatures in the ABIs of a dev catalog, as `evm-atlas import-signatures` "
        "reads them",
    )
    p_names.add_argument("--db", type=Path, required=True)

    p_recompile = sub.add_parser(
        "recompile-catalog",
        help="Fill a dev catalog with real contracts, compiled again with random settings",
    )
    p_recompile.add_argument("--db", type=Path, required=True)
    p_recompile.add_argument("--origin", type=Path, required=True, help="Dev catalog to draw from")
    p_recompile.add_argument("--count", type=int, default=300)
    p_recompile.add_argument("--rare-settings", action="store_true", help="As in generate-catalog")
    p_recompile.add_argument(
        "--no-metadata",
        action="store_true",
        help="Leave out what names the compiler (solc 0.8.18, Solar), with the same other settings",
    )

    p_refine = sub.add_parser(
        "refine-layouts",
        help="Complete the storage layouts of a catalog, and make those that old compilers did not print",
    )
    p_refine.add_argument("--db", type=Path, required=True)
    p_refine.add_argument(
        "--solc",
        dest="compilers",
        nargs="+",
        required=True,
        help="Compilers from 0.4.12 on. Each contract gets its own release, or else the next one of its line",
    )
    p_refine.add_argument(
        "--vyper",
        dest="vypers",
        nargs="+",
        default=[],
        help="Compilers from 0.2.16 on. Each contract without a usable layout needs its own; older ones need none",
    )
    p_refine.add_argument("--jobs", type=int, default=4)

    p_fetch = sub.add_parser(
        "fetch-sources",
        help="Keep the compiler inputs of a catalog's contracts in a file, from Sourcify's Parquet export",
    )
    p_fetch.add_argument("--db", type=Path, required=True)
    p_fetch.add_argument(
        "--to", type=Path, required=True, help="Of the same split. Adds what the file does not have"
    )

    for p_reader in (p_sources, p_labels, p_recompile, p_refine):
        p_reader.add_argument(
            "--sources",
            type=Path,
            help="File of `fetch-sources`. Without it each contract is a lookup at Sourcify's API, "
            "which refuses more than a few",
        )

    p_suite = sub.add_parser(
        "generate-suite",
        help="Rewrite the generated contracts that `evm-eval known-errors` checks in CI",
    )
    p_suite.add_argument("--out", type=Path, default=GENERATED_DIR)
    p_suite.add_argument(
        "--add", action="store_true", help="Keep the contracts that are there, for a new compiler"
    )

    for p_generator, use in (
        (p_generate, "Binaries to spread over"),
        (p_suite, "One per contract"),
        (p_recompile, "One is drawn for each contract; Vyper is not used"),
    ):
        p_generator.add_argument(
            *("--solc", "--vyper"),
            dest="compilers",
            nargs="+",
            action="extend",
            required=True,
            help=f"Compilers. {use}",
        )
        p_generator.add_argument("--seed", type=int, required=True, help="Use a new one to retest")
        p_generator.add_argument("--jobs", type=int, default=4)

    for p_measure in (p_eval, p_compile, p_proxy, p_activity, p_sources, p_mutability):
        p_measure.add_argument(
            "--fresh",
            action="store_true",
            help="Re-analyze a private copy with this checkout's evm-atlas binary first",
        )

    p_llm_status = sub.add_parser(
        "llm-status",
        help="Inspect configured LLM API status and local CPU core count",
    )
    p_llm_status.add_argument("--provider", choices=["openai", "anthropic", "gemini"], default=None)
    p_llm_status.add_argument("--llm-url", default=None)
    p_llm_status.add_argument("--model", default=None)

    p_llm_lift = sub.add_parser(
        "llm-lift",
        help="Batch-lift contracts using any configured LLM API (OpenAI-compatible/Anthropic/Gemini)",
    )
    p_llm_lift.add_argument("--db", type=Path, default=Path("../data/atlas.db"))
    p_llm_lift.add_argument("--codehashes", nargs="*", default=None)
    p_llm_lift.add_argument("--limit", type=int, default=8)
    p_llm_lift.add_argument("--concurrency", type=int, default=4)
    p_llm_lift.add_argument(
        "--effort",
        choices=["none", "low", "high", "max"],
        default="low",
        help="Reasoning effort tier (when supported by backend)",
    )
    p_llm_lift.add_argument("--provider", choices=["openai", "anthropic", "gemini"], default=None)
    p_llm_lift.add_argument("--llm-url", default=None)
    p_llm_lift.add_argument("--model", default=None)
    p_llm_lift.add_argument("--api-key", default=None)
    p_llm_lift.add_argument("--json", action="store_true")

    p_llm_diag = sub.add_parser(
        "llm-diagnose",
        help="Use any configured LLM API to diagnose eval failure patterns for evm-re",
    )
    p_llm_diag.add_argument("--db", type=Path, default=Path("../data/atlas.db"))
    p_llm_diag.add_argument("--max-cases", type=int, default=3)
    p_llm_diag.add_argument("--effort", choices=["none", "low", "high", "max"], default="high")
    p_llm_diag.add_argument("--provider", choices=["openai", "anthropic", "gemini"], default=None)
    p_llm_diag.add_argument("--llm-url", default=None)
    p_llm_diag.add_argument("--model", default=None)
    p_llm_diag.add_argument("--api-key", default=None)
    p_llm_diag.add_argument("--json", action="store_true")

    return parser


def format_eval_summary(report: dict[str, Any]) -> str:
    """Render a human-readable eval summary from an `evaluate_store` report."""
    lines = [f"Evaluated {report['contracts_evaluated']} verified unique bytecodes:"]
    for label, kind in (("Selectors", "selectors"), ("Events", "events"), ("Errors", "errors")):
        k = report[kind]
        ceiling = (
            f"  attainable R={k['attainable_recall']:.4f} of {k['attainable']}"
            if "attainable" in k
            else ""
        )
        lines.append(
            f"  {label:<10}: P={k['precision']:.4f}  R={k['recall']:.4f}  F1={k['f1']:.4f} "
            f"(tp={k['tp']} pred={k['pred']} gt={k['gt']}){ceiling}"
        )
        if k.get("unlistable"):
            lines.append(
                f"              P={k['listable_precision']:.4f} without {k['unlistable']} from "
                "compilers whose ABI cannot list errors"
            )
    m = report["mutability"]
    lines.append(f"  Mutability: acc={m['accuracy']:.4f} ({m['exact']}/{m['checked']})")
    if "by_compiler" in m:
        lines[-1] += f", {m['by_compiler']} of them judged by the compiler's own check"
        lines[-1] += f", and {m['unproven']} are stricter than anything proves"
    if m.get("unlabelled"):
        lines[-1] += f", and {m['unlabelled']} functions whose ABI does not say if they take ether"
    f = report["fallback"]
    lines.append(
        f"  Fallback  : P={f['precision']:.4f}  R={f['recall']:.4f}  F1={f['f1']:.4f} "
        f"(tp={f['tp']} pred={f['pred']} gt={f['gt']})"
    )
    if "compiler" in report:
        c, v = report["compiler"], report["version"]
        lines.append(
            f"  Compiler  : P={c['precision']:.4f}  R={c['recall']:.4f} (right={c['tp']} "
            f"named={c['pred']} of {c['gt']}), version right={v['tp']} named={v['pred']} of {v['gt']}"
        )
    if "storage" in report:
        lines.append(
            f"  Storage, {report['storage']['contracts']} contracts with a known layout"
            f" ({report.get('without_layout', 'few')} have none):"
        )
        for kind in (*KINDS, "namespaces"):
            k = report["storage"].get(kind)
            if k is None:  # only layouts of generated contracts list namespaces
                continue
            ceiling = (
                f"  attainable R={k['attainable_recall']:.4f} of {k['attainable']}"
                if "attainable" in k
                else ""
            )
            lines.append(
                f"    {kind:<8}: P={k['precision']:.4f}  R={k['recall']:.4f}  F1={k['f1']:.4f} "
                f"(correct={k['correct']}/{k['pred']} found={k['found']}/{k['gt']}){ceiling}"
            )
        if w := report["storage"].get("writes"):
            lines.append(
                f"    writes  : {w['missed']} missed and {w['extra']} extra of {w['checked']}"
            )
    if c := report.get("code"):
        lines.append(f"  Operations, {c['contracts']} contracts whose own code is known:")
        for operation in OPERATIONS:
            k = c[operation]
            if not k["gt"] and not k["pred"]:
                continue
            lines.append(
                f"    {operation:<12}: P={k['precision']:.4f}  R={k['recall']:.4f}  "
                f"F1={k['f1']:.4f} (tp={k['tp']} pred={k['pred']} gt={k['gt']})"
            )
        if c["undecided"]:
            lines.append(f"    undecided   : {c['undecided']}, in functions that no code names")
        lines.append(
            f"    placed in data: {c['misplaced_functions']} functions and "
            f"{c['misplaced_events']} events"
        )
    if report.get("blind"):
        lines.append("  Blind holdout: aggregates only")
    for stratum, b in report.get("by_stratum", {}).items():
        s, e, r, m = b["selectors"], b["events"], b["errors"], b["mutability"]
        errors = ""  # most compilers have none, and a row of zeros would read as a failure
        if r["gt"] or r["pred"]:
            errors = f" errors P={r['precision']:.4f} R={r['recall']:.4f} F1={r['f1']:.4f} |"
        lines.append(
            f"  {stratum:<20} n={b['contracts']:<4}"
            f" selectors P={s['precision']:.4f} R={s['recall']:.4f} F1={s['f1']:.4f} |"
            f" events P={e['precision']:.4f} R={e['recall']:.4f} F1={e['f1']:.4f} |"
            f"{errors} mutability={m['accuracy']:.4f}"
        )
    for c in report.get("per_contract", []):
        if c["missed_selectors"] or c["extra_selectors"]:
            lines.append("")
            lines.append(
                f"  [{c['contract_name']} | {c['compiler_version']} | {c['codehash'][:14]}]"
                f" tp={c['tp_selectors']}/{c['gt_selectors']}"
            )
            if c["missed_selectors"]:
                missed = c["missed_selectors"]
                missed_suffix = f", ... (+{len(missed) - 6} more)" if len(missed) > 6 else ""
                lines.append(f"    missed ({len(missed)}): {', '.join(missed[:6])}{missed_suffix}")
            if c["extra_selectors"]:
                extra = c["extra_selectors"]
                extra_suffix = f", ... (+{len(extra) - 6} more)" if len(extra) > 6 else ""
                lines.append(f"    extra  ({len(extra)}): {', '.join(extra[:6])}{extra_suffix}")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    try:
        return _run(argv)
    except BlindCatalogError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def _run(argv: Sequence[str] | None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.cmd == "sync-blocks":
        if args.from_block < 0 or args.to_block < 0:
            parser.error("--from-block and --to-block must be non-negative")
        if args.from_block > args.to_block:
            parser.error("--from-block must be <= --to-block")
        if args.to_block - args.from_block + 1 > MAX_BLOCK_RANGE:
            parser.error(f"block range exceeds maximum of {MAX_BLOCK_RANGE} blocks")
    elif args.cmd == "llm-lift":
        if args.limit < 1:
            parser.error("--limit must be >= 1")
        if not 1 <= args.concurrency <= 32:
            parser.error("--concurrency must be between 1 and 32")
    elif args.cmd == "llm-diagnose":
        if args.max_cases < 1:
            parser.error("--max-cases must be >= 1")

    if (sources := getattr(args, "sources", None)) and not sources.is_file():
        parser.error(f"--sources: there is no file {sources}")

    if getattr(args, "fresh", False):
        with fresh_catalog(args.db, find_rust_cli()) as copy:
            args.db = copy
            return _dispatch(args)
    return _dispatch(args)


def _dispatch(args: argparse.Namespace) -> int:
    sources = getattr(args, "sources", None)
    stored = partial(read_input, sources) if sources else None

    if args.cmd == "rpc-check":
        with ArchiveRpcClient(url=args.rpc) as rpc:
            chain_id = rpc.chain_id()
            head_block = rpc.block_number()
            if args.json:
                print(
                    json.dumps(
                        {"url": rpc.url, "chain_id": chain_id, "head_block": head_block},
                        indent=2,
                    )
                )
            else:
                print(f"Connected to {rpc.url} | chain_id={chain_id} | head_block={head_block}")
        return 0

    if args.cmd == "bootstrap-sourcify":
        res = bootstrap_from_sourcify(
            addresses=args.addresses,
            db_path=args.db,
            rpc_url=args.rpc,
            use_rpc_fallback=not args.no_rpc,
        )
        print(json.dumps(res, indent=2))
        return 0

    if args.cmd == "sync-blocks":
        rows: list[dict[str, Any]] = []
        with ArchiveRpcClient(url=args.rpc) as rpc:
            for blk in range(args.from_block, args.to_block + 1):
                created = rpc.scan_block_creations(blk)
                rows.extend(created)
                if created and not args.json:
                    print(f"block {blk}: found {len(created)} new contract(s)")
        if not rows:
            if args.json:
                print(
                    json.dumps(
                        {
                            "from_block": args.from_block,
                            "to_block": args.to_block,
                            "contracts_found": 0,
                            "contracts": [],
                        },
                        indent=2,
                    )
                )
            else:
                print("No top-level deployments found in range.")
            return 0
        cli_bin = find_rust_cli()
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                "w", suffix=".jsonl", delete=False, encoding="utf-8"
            ) as tmp:
                tmp_path = Path(tmp.name)
                for row in rows:
                    tmp.write(json.dumps(row) + "\n")
            subprocess.run(
                [
                    str(cli_bin),
                    "ingest-jsonl",
                    str(tmp_path),
                    "--db",
                    str(args.db),
                    "--source",
                    "rpc_sync",
                ],
                check=True,
            )
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)
        if args.json:
            print(
                json.dumps(
                    {
                        "from_block": args.from_block,
                        "to_block": args.to_block,
                        "contracts_found": len(rows),
                        "contracts": rows,
                    },
                    indent=2,
                )
            )
        return 0

    if args.cmd == "eval":
        report = evaluate_store(args.db)
        if args.json:
            print(json.dumps(report, indent=2))
            return 0
        print(format_eval_summary(report))
        return 0

    if args.cmd == "generate-catalog":
        compilers = [load_compiler(path) for path in args.compilers]
        stats = generate_catalog(
            args.db,
            compilers,
            args.count,
            seed=args.seed,
            jobs=args.jobs,
            rare=args.rare_settings,
            only=args.only,
        )
        print(json.dumps(stats, indent=2))
        return 0

    if args.cmd == "abi-names":
        print("\n".join(abi_names(args.db)))
        return 0

    if args.cmd == "recompile-catalog":
        stats = recompile_catalog(
            args.origin,
            args.db,
            [load_compiler(path) for path in args.compilers],
            args.count,
            seed=args.seed,
            jobs=args.jobs,
            rare=args.rare_settings,
            metadata=not args.no_metadata,
            fetch=stored,
        )
        print(json.dumps(stats, indent=2))
        return 0

    if args.cmd == "fetch-sources":
        report = fetch_sources(
            args.db,
            args.to,
            SourcifyExport(),
            progress=lambda line: print(line, file=sys.stderr, flush=True),
        )
        print(json.dumps(report, indent=2))
        return 0

    if args.cmd == "refine-layouts":
        paths = [*args.compilers, *args.vypers]
        compilers = [load_compiler(path, FIRST_WITH_TREE) for path in paths]
        report = refine_layouts(args.db, compilers, fetch=stored, jobs=args.jobs)
        print(json.dumps(report, indent=2))
        return 0

    if args.cmd == "generate-suite":
        compilers = [load_compiler(path) for path in args.compilers]
        stats = write_suite(args.out, compilers, seed=args.seed, jobs=args.jobs, add=args.add)
        print(json.dumps(stats, indent=2))
        return 0

    if args.cmd == "sample-catalog":
        with ArchiveRpcClient(url=args.rpc) as rpc:
            result = sample_catalog(
                args.db,
                args.split,
                dict(args.quota or (PROXY_QUOTAS if args.proxies else DEFAULT_QUOTAS)),
                args.exclude_db,
                args.golden,
                source=SourcifyExport(ranges=args.ranges),
                rpc=rpc,
                proxies_only=args.proxies,
                progress=lambda line: print(line, file=sys.stderr, flush=True),
            )
        print(json.dumps(result, indent=2))
        return 0 if result["complete"] else 1

    if args.cmd in ("sample-active", "sample-created"):
        sample = sample_active if args.cmd == "sample-active" else sample_created
        with ArchiveRpcClient(url=args.rpc) as rpc:
            result = sample(
                args.db,
                args.split,
                args.exclude_db,
                args.golden,
                rpc=rpc,
                blocks=args.blocks,
                progress=lambda line: print(line, file=sys.stderr, flush=True),
            )
        print(json.dumps(result, indent=2))
        return 0

    if args.cmd == "activity-eval":
        print(json.dumps(evaluate_activity(args.db), indent=2))
        return 0

    if args.cmd == "trace-activity":
        with ArchiveRpcClient(url=args.rpc) as rpc:
            stats = trace_activity(
                args.db,
                find_rust_cli(),
                rpc,
                args.solc,
                no_sigs=args.no_sigs,
                jobs=args.jobs,
                contracts=args.contracts,
                block=args.block,
                steered=args.steered,
                progress=lambda line: print(line, file=sys.stderr, flush=True),
            )
        print(json.dumps(stats, indent=2))
        return 0

    if args.cmd == "trace-flow":
        with ArchiveRpcClient(url=args.rpc) as rpc:
            stats = trace_flow(
                args.db, rpc, progress=lambda line: print(line, file=sys.stderr, flush=True)
            )
        print(json.dumps(stats, indent=2))
        return 0

    if args.cmd == "flow-eval":
        print(json.dumps(evaluate_flow(args.db, find_scorer(), args.jobs), indent=2))
        return 0

    if args.cmd == "type-eval":
        print(json.dumps(evaluate_types(args.db, find_scorer(), args.jobs), indent=2))
        return 0

    if args.cmd == "trace-calls":
        with ArchiveRpcClient(url=args.rpc) as rpc:
            stats = trace_calls(
                args.db, rpc, progress=lambda line: print(line, file=sys.stderr, flush=True)
            )
        print(json.dumps(stats, indent=2))
        return 0

    if args.cmd == "call-eval":
        report = evaluate_calls(
            args.db, find_rust_cli(), args.solc, no_sigs=args.no_sigs, jobs=args.jobs
        )
        print(json.dumps(report, indent=2))
        return 0

    if args.cmd == "behavior-eval":
        with ArchiveRpcClient(url=args.rpc) as rpc:
            report = evaluate_behavior(
                args.db,
                find_rust_cli(),
                rpc,
                args.solc,
                no_sigs=args.no_sigs,
                jobs=args.jobs,
                contracts=args.contracts,
                block=args.block,
                progress=lambda line: print(line, file=sys.stderr, flush=True),
            )
        print(json.dumps(report, indent=2))
        return 0

    if args.cmd == "source-eval":
        print(json.dumps(evaluate_sources(args.db, stored), indent=2))
        return 0

    if args.cmd == "mutability-eval":
        print(json.dumps(evaluate_mutability(args.db), indent=2))
        return 0

    if args.cmd == "refine-labels":
        report = refine_labels(args.db, load_releases(args.solc), stored, jobs=args.jobs)
        print(json.dumps(report, indent=2))
        return 0

    if args.cmd == "dispatch-eval":
        with ArchiveRpcClient(url=args.rpc) as rpc:
            report = evaluate_dispatch(
                args.db,
                rpc,
                contracts=args.contracts,
                block=args.block,
                progress=lambda line: print(line, file=sys.stderr, flush=True),
            )
        print(json.dumps(report, indent=2))
        return 0

    if args.cmd == "cost-eval":
        report = measure_costs(
            args.db,
            find_rust_cli(),
            args.baseline,
            jobs=args.jobs,
            timeout=args.timeout,
            command=args.command,
        )
        print(json.dumps(report, indent=2))
        return 0

    if args.cmd == "compare":
        after = args.after or find_rust_cli()
        report = compare_engines(args.before, after, args.db, args.scorers)
        print(json.dumps(report, indent=2) if args.json else format_comparison(report))
        return 1 if report["findings"] else 0

    if args.cmd == "check-split":
        result = check_split(args.db, args.against, args.golden)
        print(json.dumps(result, indent=2))
        return 0 if result["disjoint"] and not result["damaged"] else 1

    if args.cmd == "compile-rate":
        report = measure_compile_rate(args.db, find_rust_cli(), args.solc, no_sigs=args.no_sigs)
        print(json.dumps(report, indent=2))
        return 0

    if args.cmd == "proxy-eval":
        with ArchiveRpcClient(url=args.rpc) as rpc:
            print(json.dumps(evaluate_proxies(args.db, rpc), indent=2))
        return 0

    if args.cmd == "llm-status":
        print(
            json.dumps(
                check_llm_status(
                    provider=args.provider,
                    base_url=args.llm_url,
                    model=args.model,
                ),
                indent=2,
            )
        )
        return 0

    if args.cmd == "llm-lift":
        rows = asyncio.run(
            batch_lift_contracts(
                db_path=args.db,
                codehashes=args.codehashes,
                limit=args.limit,
                concurrency=args.concurrency,
                reasoning_effort=args.effort,
                provider=args.provider,
                base_url=args.llm_url,
                model=args.model,
                api_key=args.api_key,
            )
        )
        if args.json:
            print(json.dumps(rows, indent=2))
            return 0
        print(f"Lifted {len(rows)} contract(s):")
        for r in rows:
            print(
                f"  {r['codehash'][:14]} | {r['elapsed_ms']}ms | "
                f"ptok={r.get('prompt_tokens')} (cached={r.get('cached_tokens')}) "
                f"ctok={r.get('completion_tokens')}"
            )
        return 0

    if args.cmd == "llm-diagnose":
        rows = asyncio.run(
            diagnose_eval_failures(
                db_path=args.db,
                max_cases=args.max_cases,
                reasoning_effort=args.effort,
                provider=args.provider,
                base_url=args.llm_url,
                model=args.model,
                api_key=args.api_key,
            )
        )
        if args.json:
            print(json.dumps(rows, indent=2))
            return 0
        if not rows:
            print("No failing contracts to diagnose!")
            return 0
        for r in rows:
            print(
                f"\n=== Diagnosis: {r['contract_name']} ({r['codehash'][:14]}) [{r['elapsed_ms']}ms] ==="
            )
            print(r["content"])
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
