"""Provider-agnostic async LLM router for semantic lifting & compiler-idiom diagnosis.

Supports any LLM backend — cloud APIs or local OpenAI-compatible servers:
- `openai`    : OpenAI-compatible `/v1/chat/completions` (OpenAI, OpenRouter, DeepSeek, vLLM, etc.)
- `anthropic` : Anthropic `/v1/messages`
- `gemini`    : Google Gemini `/v1beta/models/<model>:generateContent`

Configure via CLI flags or env vars:
  EVM_ATLAS_LLM_PROVIDER (openai | anthropic | gemini, default: openai)
  EVM_ATLAS_LLM_URL      (default: provider standard endpoint)
  EVM_ATLAS_LLM_MODEL    (required for lift/diagnose if --model is not passed)
  EVM_ATLAS_LLM_API_KEY  (or OPENROUTER_API_KEY / OPENAI_API_KEY / ANTHROPIC_API_KEY / GEMINI_API_KEY)
"""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import subprocess
import time
from pathlib import Path
from typing import Any

import httpx

from .eval_loop import evaluate_store
from .sourcify import find_rust_cli

DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1"

LIFT_SYSTEM_PROMPT = """You are an expert Ethereum Virtual Machine (EVM) reverse engineer.
You are given deterministic static & symbolic analysis from `evm-re` (metadata, proxy classification,
recovered storage slots, events, external function selectors with resolved 4-byte names and mutability)
plus a slice of EVM disassembly.

Produce:
1. A clean, idiomatic, readable Solidity 0.8.x contract reconstruction preserving every recovered
   selector, event topic0, and storage slot layout.
2. Clear semantic names for state variables, internal helpers, and parameters where inferable.
3. Short inline comments explaining protocol behavior (e.g. ERC-20, proxy, AMM, vault, access control).
Do not invent functions or storage slots that are not supported by the analysis or disassembly.
Return ONLY a fenced ```solidity ... ``` block followed by a concise 3-bullet summary."""

DIAGNOSE_SYSTEM_PROMPT = """You are an expert EVM compiler and bytecode reverse-engineering systems engineer.
You are given an `evm-re` evaluation failure case on a verified Ethereum mainnet contract:
the ground-truth ABI items missed or misclassified, the compiler version, and the relevant EVM disassembly.

Identify the exact compiler code-generation pattern responsible (e.g., dispatcher instruction idiom,
Vyper memory-backed selector, Solidity via-ir optimization, indirect jump, event topic construction,
or CALLVALUE guard variant) and propose a concise, general Rust detection rule for `crates/evm-re`."""


def resolve_llm_config(
    provider: str | None = None,
    base_url: str | None = None,
    model: str | None = None,
    api_key: str | None = None,
) -> dict[str, str | None]:
    prov = (provider or os.environ.get("EVM_ATLAS_LLM_PROVIDER") or "openai").strip().lower()
    default_urls = {
        "openai": DEFAULT_OPENAI_BASE_URL,
        "anthropic": "https://api.anthropic.com",
        "gemini": "https://generativelanguage.googleapis.com",
    }
    url = (
        base_url
        or os.environ.get("EVM_ATLAS_LLM_URL")
        or default_urls.get(prov, DEFAULT_OPENAI_BASE_URL)
    ).rstrip("/")
    mdl = model or os.environ.get("EVM_ATLAS_LLM_MODEL")
    key = api_key or os.environ.get("EVM_ATLAS_LLM_API_KEY")
    if not key:
        if prov == "anthropic":
            key = os.environ.get("ANTHROPIC_API_KEY")
        elif prov == "gemini":
            key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
        else:
            key = os.environ.get("OPENROUTER_API_KEY") or os.environ.get("OPENAI_API_KEY")
    return {"provider": prov, "base_url": url, "model": mdl, "api_key": key}


def check_llm_status(
    provider: str | None = None,
    base_url: str | None = None,
    model: str | None = None,
) -> dict[str, Any]:
    cfg = resolve_llm_config(provider=provider, base_url=base_url, model=model)
    info: dict[str, Any] = {
        "provider": cfg["provider"],
        "llm_base_url": cfg["base_url"],
        "default_model": cfg["model"],
        "api_key_configured": bool(cfg["api_key"]),
        "llm_reachable": False,
        "cpu_cores": os.cpu_count(),
    }

    if cfg["provider"] == "openai":
        models_url = (
            f"{cfg['base_url']}/models"
            if (cfg["base_url"] or "").endswith("/v1")
            else f"{cfg['base_url']}/v1/models"
        )
        try:
            headers = {"Authorization": f"Bearer {cfg['api_key']}"} if cfg["api_key"] else {}
            with httpx.Client(timeout=3.0) as client:
                r = client.get(models_url, headers=headers)
                info["llm_http_status"] = r.status_code
                if r.status_code == 200:
                    info["llm_reachable"] = True
        except Exception as exc:
            info["llm_error"] = f"{type(exc).__name__}: {exc}"
    else:
        info["llm_reachable"] = bool(cfg["api_key"])
    return info


async def _chat_complete(
    client: httpx.AsyncClient,
    cfg: dict[str, str | None],
    system_prompt: str,
    user_prompt: str,
    reasoning_effort: str = "low",
    max_tokens: int = 4096,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    provider = cfg["provider"] or "openai"
    base_url = cfg["base_url"] or DEFAULT_OPENAI_BASE_URL
    model = cfg["model"]
    if not model:
        raise ValueError("No LLM model configured. Pass --model or set EVM_ATLAS_LLM_MODEL.")
    api_key = cfg["api_key"]

    if provider == "anthropic":
        headers = {
            "x-api-key": api_key or "",
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        payload: dict[str, Any] = {
            "model": model,
            "max_tokens": max_tokens,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
        }
        resp = await client.post(f"{base_url}/v1/messages", headers=headers, json=payload)
        resp.raise_for_status()
        data = resp.json()
        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        text_parts = [b.get("text", "") for b in data.get("content", []) if b.get("type") == "text"]
        usage = data.get("usage") or {}
        return {
            "content": "\n".join(text_parts),
            "reasoning": "",
            "prompt_tokens": usage.get("input_tokens"),
            "completion_tokens": usage.get("output_tokens"),
            "cached_tokens": usage.get("cache_read_input_tokens"),
            "elapsed_ms": elapsed_ms,
        }

    if provider == "gemini":
        params = {"key": api_key} if api_key else {}
        payload = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {"temperature": 0.0, "maxOutputTokens": max_tokens},
        }
        resp = await client.post(
            f"{base_url}/v1beta/models/{model}:generateContent",
            params=params,
            json=payload,
        )
        resp.raise_for_status()
        data = resp.json()
        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        parts = ((data.get("candidates") or [{}])[0].get("content") or {}).get("parts") or []
        usage = data.get("usageMetadata") or {}
        return {
            "content": "\n".join(p.get("text", "") for p in parts if "text" in p),
            "reasoning": "",
            "prompt_tokens": usage.get("promptTokenCount"),
            "completion_tokens": usage.get("candidatesTokenCount"),
            "cached_tokens": usage.get("cachedContentTokenCount"),
            "elapsed_ms": elapsed_ms,
        }

    # Default: OpenAI-compatible (`/v1/chat/completions`, or base_url already ending with `/v1`)
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    endpoint = (
        f"{base_url}/chat/completions"
        if base_url.endswith("/v1")
        else f"{base_url}/v1/chat/completions"
    )
    payload = {
        "model": model,
        "temperature": 0.0,
        "max_tokens": max_tokens,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }
    if reasoning_effort and reasoning_effort != "none":
        payload["reasoning_effort"] = reasoning_effort

    resp = await client.post(endpoint, headers=headers, json=payload)
    resp.raise_for_status()
    data = resp.json()
    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    choice = data["choices"][0]["message"]
    usage = data.get("usage") or {}
    return {
        "content": choice.get("content") or "",
        "reasoning": choice.get("reasoning_content") or "",
        "prompt_tokens": usage.get("prompt_tokens"),
        "completion_tokens": usage.get("completion_tokens"),
        "cached_tokens": (usage.get("prompt_tokens_details") or {}).get("cached_tokens"),
        "elapsed_ms": elapsed_ms,
    }


def _build_contract_prompt(
    cli_bin: Path, db_path: Path, codehash: str, disasm_limit: int = 250
) -> str:
    skeleton = subprocess.run(
        [str(cli_bin), "emit", "--codehash", codehash, "--db", str(db_path)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    disasm = subprocess.run(
        [
            str(cli_bin),
            "disasm",
            "--codehash",
            codehash,
            "--db",
            str(db_path),
            "--limit",
            str(disasm_limit),
        ],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return (
        f"## Deterministic `evm-re` Skeleton (codehash={codehash})\n"
        f"```solidity\n{skeleton}\n```\n\n"
        f"## Leading EVM Disassembly (first {disasm_limit} instructions)\n"
        f"```evm\n{disasm}\n```"
    )


async def batch_lift_contracts(
    db_path: Path,
    codehashes: list[str] | None = None,
    limit: int = 8,
    concurrency: int = 4,
    reasoning_effort: str = "low",
    provider: str | None = None,
    base_url: str | None = None,
    model: str | None = None,
    api_key: str | None = None,
    pass_name: str = "semantic_v1",
) -> list[dict[str, Any]]:
    """Run async concurrent semantic lifting via any configured LLM provider and persist to SQLite."""
    cfg = resolve_llm_config(provider=provider, base_url=base_url, model=model, api_key=api_key)
    mdl = cfg["model"]
    if not mdl:
        raise ValueError("No LLM model configured. Pass --model or set EVM_ATLAS_LLM_MODEL.")
    cli_bin = find_rust_cli()

    conn = sqlite3.connect(db_path)
    try:
        if codehashes:
            targets = codehashes
        else:
            rows = conn.execute(
                """
                SELECT b.codehash
                FROM bytecodes b
                LEFT JOIN decompilations d
                  ON d.codehash = b.codehash AND d.pass_name = ? AND d.model = ?
                WHERE d.codehash IS NULL
                ORDER BY b.raw_len ASC
                LIMIT ?
                """,
                (pass_name, mdl, limit),
            ).fetchall()
            targets = [r[0] for r in rows]
    finally:
        conn.close()

    if not targets:
        return []

    sem = asyncio.Semaphore(max(1, min(concurrency, 32)))
    async with httpx.AsyncClient(timeout=300.0) as client:

        async def run_one(ch: str) -> dict[str, Any]:
            prompt = await asyncio.to_thread(_build_contract_prompt, cli_bin, db_path, ch)
            async with sem:
                out = await _chat_complete(
                    client=client,
                    cfg=cfg,
                    system_prompt=LIFT_SYSTEM_PROMPT,
                    user_prompt=prompt,
                    reasoning_effort=reasoning_effort,
                )
            return {"codehash": ch, **out}

        results = await asyncio.gather(*(run_one(ch) for ch in targets))

    conn = sqlite3.connect(db_path)
    try:
        for r in results:
            conn.execute(
                """
                INSERT INTO decompilations (
                    codehash, pass_name, model, reasoning_effort, source_code,
                    summary_json, prompt_tokens, completion_tokens, elapsed_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(codehash, pass_name, model) DO UPDATE SET
                    reasoning_effort = excluded.reasoning_effort,
                    source_code = excluded.source_code,
                    summary_json = excluded.summary_json,
                    prompt_tokens = excluded.prompt_tokens,
                    completion_tokens = excluded.completion_tokens,
                    elapsed_ms = excluded.elapsed_ms,
                    created_at = datetime('now')
                """,
                (
                    r["codehash"],
                    pass_name,
                    mdl,
                    reasoning_effort,
                    r["content"],
                    json.dumps(
                        {"provider": cfg["provider"], "cached_tokens": r.get("cached_tokens")}
                    ),
                    r.get("prompt_tokens"),
                    r.get("completion_tokens"),
                    r.get("elapsed_ms"),
                ),
            )
        conn.commit()
    finally:
        conn.close()

    return results


async def diagnose_eval_failures(
    db_path: Path,
    max_cases: int = 3,
    reasoning_effort: str = "high",
    provider: str | None = None,
    base_url: str | None = None,
    model: str | None = None,
    api_key: str | None = None,
) -> list[dict[str, Any]]:
    """Feed top `eval` misses + disassembly to any configured LLM API to discover new EVM patterns."""
    cfg = resolve_llm_config(provider=provider, base_url=base_url, model=model, api_key=api_key)
    if not cfg["model"]:
        raise ValueError("No LLM model configured. Pass --model or set EVM_ATLAS_LLM_MODEL.")
    cli_bin = find_rust_cli()
    report = evaluate_store(db_path)

    failures = [
        c
        for c in report["per_contract"]
        if c["missed_selectors"]
        or c["extra_selectors"]
        or c["tp_events"] < c["gt_events"]
        or (c["mut_checked"] > 0 and c["mut_exact"] < c["mut_checked"])
    ][:max_cases]

    if not failures:
        return []

    async with httpx.AsyncClient(timeout=300.0) as client:

        async def run_case(case: dict[str, Any]) -> dict[str, Any]:
            ch = case["codehash"]
            disasm = await asyncio.to_thread(
                lambda: (
                    subprocess.run(
                        [
                            str(cli_bin),
                            "disasm",
                            "--codehash",
                            ch,
                            "--db",
                            str(db_path),
                            "--limit",
                            "200",
                        ],
                        capture_output=True,
                        text=True,
                        check=True,
                    ).stdout
                )
            )
            prompt = (
                f"Contract: {case['contract_name']} (compiler={case['compiler_version']}, codehash={ch})\n"
                f"Selectors: tp={case['tp_selectors']}/{case['gt_selectors']}, "
                f"missed={case['missed_selectors'][:10]}, extra={case['extra_selectors'][:10]}\n"
                f"Events: tp={case['tp_events']}/{case['gt_events']}\n"
                f"Mutability exact: {case['mut_exact']}/{case['mut_checked']}\n\n"
                f"Leading disassembly:\n```evm\n{disasm}\n```"
            )
            out = await _chat_complete(
                client=client,
                cfg=cfg,
                system_prompt=DIAGNOSE_SYSTEM_PROMPT,
                user_prompt=prompt,
                reasoning_effort=reasoning_effort,
            )
            return {"codehash": ch, "contract_name": case["contract_name"], **out}

        return await asyncio.gather(*(run_case(c) for c in failures))
