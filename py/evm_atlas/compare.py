"""Compare two engine builds on the same contracts: what each one gets right and wrong, and where.

Two scores only compare if both engines saw the same contracts. Catalogs grow while others work, and a
rate with four digits hides a single fact. So this freezes every catalog before an engine runs, lets
both engines analyze that copy, and counts facts instead of rates.

Of a blind holdout, only sums over published strata leave this module.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
from collections import Counter
from collections.abc import Iterable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing, contextmanager
from math import exp, lgamma, log
from pathlib import Path
from typing import Any, NamedTuple

from .eval_loop import ContractEvalResult, ScoredContract, fresh_catalog, score_store
from .flow_truth import run_scorer
from .split import MIN_BLIND_STRATUM, is_blind
from .storage_truth import KINDS
from .type_truth import declared_contracts

ALL = "all"
# A gain on dev does not transfer if chance alone would rarely leave so few of it for the holdout.
UNLIKELY = 0.05
_CATALOGS_AT_ONCE = 2  # with two engines each
_SCORER_JOBS = 2
_LISTED_CONTRACTS = 10
_LISTED = ("selectors", "events", "errors", "fallback", "compiler", "version")


class Facts(NamedTuple):
    """How well an analysis answers one question about one contract."""

    right: int = 0
    wrong: int = 0
    total: int = 0
    """What there is to find. Only `writes` is judged for what an engine found, so it can differ."""
    faults: frozenset[str] = frozenset()
    """What is missed or wrong, by name. One fact lost and another one gained changes no count."""


def _faults(details: dict[str, Any], kind: str) -> frozenset[str]:
    return frozenset(
        f"{what} {name}"
        for what in ("missed", "unattainable", "extra")
        for name in details.get(f"{what}_{kind}", ())
    )


def contract_facts(result: ContractEvalResult) -> dict[str, Facts]:
    fields = result.__dict__
    facts = {}
    for kind in _LISTED:
        right, pred, total = (fields[f"{count}_{kind}"] for count in ("tp", "pred", "gt"))
        facts[kind] = Facts(right, pred - right, total, _faults(fields, kind))
    if result.unlistable_errors:  # The ABI cannot list any, so none is known to be wrong.
        facts["errors"] = Facts()
    labels = result.gt_selectors - result.unlabelled_functions
    if labels or not result.gt_selectors:
        wrong, names = result.mut_checked - result.mut_exact, frozenset(result.wrong_mutability)
        facts["mutability"] = Facts(result.mut_exact, wrong, labels, names)
    if result.storage is not None:
        counts = Counter(result.storage["counts"])
        for kind in (*KINDS, "namespaces"):
            wrong = counts[f"pred_{kind}"] - counts[f"correct_{kind}"]
            found, total = counts[f"found_{kind}"], counts[f"gt_{kind}"]
            facts[kind] = Facts(found, wrong, total, _faults(result.storage, kind))
        checked, wrong = counts["access_checked"], counts["missed_writes"] + counts["extra_writes"]
        names = _faults(result.storage, "writes")
        facts["writes"] = Facts(checked - wrong, wrong, checked, names)
    if result.code is not None:
        counts = Counter()
        for name, count in result.code["counts"].items():
            counts[name.partition("_")[0]] += count
        wrong = counts["pred"] - counts["tp"] + counts["misplaced"]
        names = _faults(result.code, "operations")
        facts["operations"] = Facts(counts["tp"], wrong, counts["gt"], names)
    return facts


def type_facts(report: dict[str, Any]) -> dict[str, Facts]:
    """What `evm-eval types` says about a contract. Each function is right, wrong, or not all known."""
    facts = {}
    for words in ("parameters", "results"):
        problems: dict[str, list[str]] = {}
        for found in report["differences"]:
            if found["words"] == words:
                wrong = problems.setdefault(found["selector"], [])
                if found["problem"] != "unknown_type":
                    wrong.append(f"{found['inferred'] or 'nothing'} for {found['declared']}")
        # How much of a function is unknown is not judged, so that part has no name.
        faults = frozenset(
            f"wrong {selector} {', '.join(wrong)}" if wrong else f"unknown {selector}"
            for selector, wrong in problems.items()
        )
        counts = report[words]
        if counts["declared"] or counts["wrong"]:
            facts[words] = Facts(counts["right"], counts["wrong"], counts["declared"], faults)
    return facts


def verdict(before: Facts, after: Facts) -> str | None:
    """`better`, `worse`, `mixed` if it is both, or None if nothing changed."""
    right, wrong = after.right - before.right, after.wrong - before.wrong
    if right == wrong == 0:
        return "mixed" if before.faults != after.faults else None
    if right >= 0 >= wrong:
        return "better"
    return "worse" if right <= 0 <= wrong else "mixed"


def chance_of_so_few(dev: int, dev_contracts: int, blind: int, blind_contracts: int) -> float:
    """How likely at most `blind` of all contracts that got better are blind if both splits gain alike.

    Given their sum, the share of the holdout is binomial, so this needs no assumption about how
    frequent the change is. That matters: one that only helps 3 contracts often misses the holdout.
    """
    n, share = dev + blind, blind_contracts / (dev_contracts + blind_contracts)

    def chance(k: int) -> float:
        # By logarithms, because thousands of contracts can get better at once.
        ways = lgamma(n + 1) - lgamma(k + 1) - lgamma(n - k + 1)
        return exp(ways + k * log(share) + (n - k) * log(1 - share))

    return min(1.0, sum(map(chance, range(blind + 1))))


def _fields(report: Any, at: str = "", depth: int = 2) -> Iterator[tuple[str, Any]]:
    if depth and isinstance(report, dict):
        for name, value in report.items():
            yield from _fields(value, f"{at}.{name}" if at else name, depth - 1)
    else:
        yield at, report


def _changed_reports(before: Path, after: Path) -> dict[str, Any]:
    """Count the reports that differ, and in which fields. No score reads all of them."""
    conn = sqlite3.connect(before)
    try:
        conn.execute("ATTACH ? AS after", (str(after),))
        rows = conn.execute(
            "SELECT a.analysis_json, b.analysis_json FROM main.bytecodes a JOIN after.bytecodes b "
            "USING (codehash) WHERE a.analysis_json IS NOT b.analysis_json"
        )
        changed, fields = 0, Counter[str]()
        for row in rows:
            # `engine` names the program, so it always differs.
            one, other = (dict(_fields(json.loads(raw) | {"engine": None})) for raw in row)
            names = [n for n in one.keys() | other.keys() if one.get(n) != other.get(n)]
            changed += bool(names)
            fields.update(names)
    finally:
        conn.close()
    return {"changed": changed, "fields": dict(sorted(fields.items()))}


def _ratios(parts: Iterable[int], wholes: Iterable[int]) -> list[float]:
    return [round(p / w, 4) if w else 0.0 for p, w in zip(parts, wholes, strict=True)]


def _summarize(pairs: Sequence[tuple[Facts, Facts]]) -> dict[str, Any]:
    right, wrong, total = (
        [sum(p[side][count] for p in pairs) for side in (0, 1)] for count in range(3)
    )
    changes = Counter(verdict(*pair) for pair in pairs)
    return {
        "judged": len(pairs),
        "right": right,
        "wrong": wrong,
        "total": total,
        "precision": _ratios(right, map(sum, zip(right, wrong, strict=True))),
        "recall": _ratios(right, total),
        "contracts": {change: changes[change] for change in ("better", "worse", "mixed")},
    }


def _pairs(
    before: Sequence[ScoredContract],
    after: Sequence[ScoredContract],
    types: Sequence[dict[str, dict[str, Facts]]],
) -> Iterator[tuple[ScoredContract, str, Facts, Facts]]:
    for one, other in zip(before, after, strict=True):
        assert one.result.codehash == other.result.codehash
        old, new = (
            contract_facts(scored.result) | known.get(scored.result.codehash, {})
            for scored, known in zip((one, other), types, strict=True)
        )
        for metric in dict.fromkeys([*old, *new]):
            yield one, metric, old.get(metric, Facts()), new.get(metric, Facts())


def _judged_by_abi(
    before: Sequence[ScoredContract], after: Sequence[ScoredContract], few: int
) -> dict[str, Any]:
    """The contracts whose labels only the ABI can judge, and the wrong labels among them."""
    pairs = [(a.result, b.result) for a, b in zip(before, after, strict=True)]
    judged = [(a, b) for a, b in pairs if a.gt_selectors > a.unlabelled_functions]
    by_abi = [(a, b) for a, b in judged if a.labels_by_abi]
    report: dict[str, Any] = {"contracts": len(by_abi)}
    # The wrong labels of a few contracts would not be anonymous, nor would those of the few others.
    if len(by_abi) >= few and not 0 < len(judged) - len(by_abi) < few:
        sides = zip(*by_abi, strict=True)
        report["wrong"] = [sum(r.mut_checked - r.mut_exact for r in side) for side in sides]
    return report


@contextmanager
def _analyzed(frozen: Path, engines: Sequence[Path]) -> Iterator[list[Path]]:
    """A copy of the catalog for each engine, analyzed side by side."""
    with ExitStack() as copies:
        with ThreadPoolExecutor(len(engines)) as pool:
            made = [pool.submit(copies.enter_context, fresh_catalog(frozen, e)) for e in engines]
        # All have ended here, also if one has failed, so no copy is left behind.
        yield [copy.result() for copy in made]


def _engine_of(analyzed: Path) -> str | None:
    with closing(sqlite3.connect(analyzed)) as conn:
        fingerprint = "SELECT json_extract(analysis_json, '$.engine.fingerprint') FROM bytecodes"
        return next(conn.execute(fingerprint), (None,))[0]


def _inferred(
    frozen: Path, scorers: Sequence[Path], engines: Sequence[str | None]
) -> list[dict[str, dict[str, Facts]]]:
    """What the engine in each scorer knows about types, by codehash. No report contains them."""
    blind, contracts, _ = declared_contracts(frozen)

    def score(scorer: Path, engine: str | None) -> dict[str, dict[str, Facts]]:
        reports = run_scorer(scorer, "types", contracts, _SCORER_JOBS, blind)
        if any(report.get("engine") != engine for report in reports):
            raise ValueError(f"{scorer} has another engine than the build that it stands for")
        return {report["codehash"]: type_facts(report) for report in reports}

    with ThreadPoolExecutor(len(scorers)) as pool:
        return list(pool.map(score, scorers, engines))


def _compare_catalog(
    frozen: Path, engines: Sequence[Path], scorers: Sequence[Path]
) -> dict[str, Any]:
    with _analyzed(frozen, engines) as (one, other):
        reports = _changed_reports(one, other)
        (blind, before), (_, after) = score_store(one), score_store(other)
        fingerprints = [_engine_of(one), _engine_of(other)]
    types = _inferred(frozen, scorers, fingerprints) if scorers else [{}, {}]
    groups: dict[str, dict[str, list[tuple[Facts, Facts]]]] = {}
    changes = []
    for contract, metric, old, new in _pairs(before, after, types):
        for group in (ALL, contract.stratum):
            groups.setdefault(group, {}).setdefault(metric, []).append((old, new))
        if change := verdict(old, new):
            changes.append(
                {
                    "codehash": contract.result.codehash,
                    "contract_name": contract.result.contract_name,
                    "stratum": contract.stratum,
                    "metric": metric,
                    "verdict": change,
                    "right": [old.right, new.right],
                    "wrong": [old.wrong, new.wrong],
                    "no_longer": sorted(old.faults - new.faults),
                    "now": sorted(new.faults - old.faults),
                }
            )
    few = MIN_BLIND_STRATUM if blind else 1
    summary = {
        group: {m: _summarize(pairs) for m, pairs in sorted(metrics.items()) if len(pairs) >= few}
        for group, metrics in sorted(groups.items())
    }
    report: dict[str, Any] = {
        "blind": blind,
        "contracts": len(before),
        "reports": reports,
        "metrics": summary.pop(ALL, {}),
        "labels_by_abi": _judged_by_abi(before, after, few),
        # Most changes touch few families of compilers, and the others would hide them.
        "strata": {
            group: changed
            for group, metrics in summary.items()
            if (changed := {m: s for m, s in metrics.items() if any(s["contracts"].values())})
        },
    }
    if not blind:
        report["changes"] = changes
    return report


def _losses(name: str, catalog: dict[str, Any]) -> Iterator[dict[str, Any]]:
    """Metrics for which some contract got worse, also if others make up for it."""

    def worse(s: dict[str, Any]) -> int:
        return s["contracts"]["worse"] + s["contracts"]["mixed"]

    for metric, s in catalog["metrics"].items():
        if worse(s):
            strata = {g: worse(m[metric]) for g, m in catalog["strata"].items() if metric in m}
            where = {group: count for group, count in strata.items() if count}
            place = {"catalog": name, "metric": metric, "contracts": worse(s), "strata": where}
            yield {"finding": "worse", **place}


def _untransferred(catalogs: Iterable[dict[str, Any]]) -> Iterator[dict[str, Any]]:
    """Metrics that improve on dev and hardly on the holdout, which is what an overfit rule does."""
    # A contract without truth for a metric cannot get better in it, and the splits can have different shares of those.
    judged, better = Counter[tuple[str, bool]](), Counter[tuple[str, bool]]()
    for catalog in catalogs:
        for metric, s in catalog["metrics"].items():
            judged[metric, catalog["blind"]] += s["judged"]
            better[metric, catalog["blind"]] += s["contracts"]["better"]
    for metric in sorted({metric for metric, _ in better}):
        if not judged[metric, False] or not judged[metric, True]:
            continue
        dev, blind = better[metric, False], better[metric, True]
        chance = chance_of_so_few(dev, judged[metric, False], blind, judged[metric, True])
        if chance < UNLIKELY:
            gain = {"dev_better": dev, "blind_better": blind, "chance": round(chance, 6)}
            yield {"finding": "no_transfer", "metric": metric, **gain}


def compare_engines(
    before: Path, after: Path, catalogs: Sequence[Path], scorers: Sequence[Path] = ()
) -> dict[str, Any]:
    """Let both engines analyze the same copy of each catalog and compare what they get right.

    `scorers` are the `evm-eval` of both builds. Without them, no inferred type is judged.
    """
    programs = [(before, after), *([tuple(scorers)] if scorers else [])]
    digests = [
        [hashlib.sha256(Path(program).read_bytes()).hexdigest() for program in pair]
        for pair in programs
    ]
    for (one, other), pair in zip(digests, programs, strict=True):
        if one == other:
            raise ValueError(f"both engines are the same program: {pair[0]} and {pair[1]}")
    if len({Path(catalog).name for catalog in catalogs}) != len(catalogs):
        raise ValueError("the files of the catalogs need different names")
    compared: dict[str, dict[str, Any]] = {}
    with tempfile.TemporaryDirectory(prefix="evm-atlas-compare-") as tmp:
        frozen = [Path(tmp) / f"{number}.db" for number in range(len(catalogs))]
        for source, copy in zip(catalogs, frozen, strict=True):
            if not Path(source).is_file():
                raise FileNotFoundError(f"catalog not found: {source}")
            src, dst = sqlite3.connect(source), sqlite3.connect(copy)
            try:
                src.backup(dst)
                split = "blind" if is_blind(dst) else "dev"
            finally:
                dst.close()
                src.close()
            compared[f"{split}: {Path(source).name}"] = {}
        with ThreadPoolExecutor(_CATALOGS_AT_ONCE) as pool:
            results = pool.map(
                lambda copy: _compare_catalog(copy, (before, after), scorers), frozen
            )
            compared = dict(zip(compared, results, strict=True))
    findings = [loss for name, catalog in compared.items() for loss in _losses(name, catalog)]
    findings += _untransferred(compared.values())
    engines = {"before": digests[0][0][:16], "after": digests[0][1][:16]}
    judged = {"types": bool(scorers)}
    return {"engines": engines, **judged, "catalogs": compared, "findings": findings}


def _row(label: str, s: dict[str, Any]) -> str:
    cells = [label]
    for name, form in (("right", ","), ("wrong", ","), ("precision", ".4f"), ("recall", ".4f")):
        before, after = (format(value, form) for value in s[name])
        cells.append(before if before == after else f"{before} → {after}")
    return "| " + " | ".join([*cells, " / ".join(map(str, s["contracts"].values()))]) + " |"


def format_comparison(report: dict[str, Any]) -> str:
    """Render the tables that the description of an engine change needs, as Markdown."""
    lines = []
    for name, catalog in report["catalogs"].items():
        reports = catalog["reports"]
        lines += [
            f"**{name}**, {catalog['contracts']:,} contracts, {reports['changed']:,} reports differ",
            "",
            "| | right | wrong | precision | recall | contracts better / worse / mixed |",
            "|---|---|---|---|---|---|",
        ]
        for stratum, metrics in (("", catalog["metrics"]), *catalog["strata"].items()):
            for metric, s in metrics.items():
                if any(s["total"] + s["wrong"]):  # no namespaces in a real catalog, for example
                    lines.append(_row(f"{stratum}: {metric}" if stratum else metric, s))
        # Nobody misses a row that is not there, so say what the findings do not cover.
        for metric in ("mutability", "values", "operations"):
            name = {"values": "storage"}.get(metric, metric)
            judged = catalog["metrics"].get(metric, {"judged": 0})["judged"]
            if missing := catalog["contracts"] - judged:
                lines += ["", f"NOT JUDGED: {name} of {missing:,} contracts"]
        if (by_abi := catalog["labels_by_abi"])["contracts"]:
            line = f"BY THE ABI ONLY: mutability of {by_abi['contracts']:,} contracts"
            if "wrong" in by_abi:
                each = zip(by_abi["wrong"], catalog["metrics"]["mutability"]["wrong"], strict=True)
                shares = [f"{part:,} of the {total:,}" for part, total in each]
                line += f", with {' → '.join(dict.fromkeys(shares))} wrong labels"
            lines += ["", line]
        if reports["fields"]:
            fields = ", ".join(f"`{field}` {count:,}" for field, count in reports["fields"].items())
            lines += ["", f"Fields that differ, with the number of reports: {fields}"]
        lines.append("")
    if not report["types"]:
        lines += ["NOT JUDGED: inferred types of parameters and results, see `--scorers`", ""]
    for f in report["findings"]:
        if f["finding"] == "no_transfer":
            lines.append(
                f"- NO TRANSFER of {f['metric']}: {f['dev_better']} dev contracts are better and "
                f"{f['blind_better']} blind ones (chance {f['chance']})"
            )
            continue
        strata = ", ".join(f"{stratum} {count}" for stratum, count in f["strata"].items())
        lines.append(f"- WORSE in {f['catalog']}, {f['metric']}: {f['contracts']} ({strata})")
        changes = report["catalogs"][f["catalog"]].get("changes", ())
        worse = [c for c in changes if c["metric"] == f["metric"] and c["verdict"] != "better"]
        for c in worse[:_LISTED_CONTRACTS]:
            named = {"now": c["now"], "no longer": c["no_longer"]}
            facts = "; ".join(
                f"{when} {', '.join(names)}" for when, names in named.items() if names
            )
            counts = "".join(f", {n} {a} → {b}" for n in ("right", "wrong") for a, b in [c[n]])
            lines.append(f"  - {c['codehash'][:14]} {c['contract_name']}{counts}: {facts}")
        if len(worse) > _LISTED_CONTRACTS:
            lines.append(f"  - and {len(worse) - _LISTED_CONTRACTS} more, see `--json`")
    return "\n".join(
        lines if report["findings"] else [*lines, "- No contract got worse in what is judged."]
    )
