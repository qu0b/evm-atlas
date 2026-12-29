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
import inspect
import json
import math
import os
import re
import sqlite3
import subprocess
import time
from collections.abc import Callable
from contextlib import closing
from pathlib import Path
from typing import Any

import httpx

from .eval_loop import evaluate_store
from .limits import ASYNC_LIMITS, LIMITS, AnswerError
from .sourcify import find_rust_cli
from .split import require_not_blind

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


SUPPORTED_PROVIDERS = ("openai", "anthropic", "gemini")
_TRANSIENT_LLM_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
_MAX_RETRY_AFTER_SECONDS = 60.0
# What the providers call an answer that is complete; some servers say nothing. Whatever else they name is
# an early end, such as a limit, a filter, or a refusal, and new API versions add more of these.
_COMPLETE = frozenset({"stop", "end_turn", "stop_sequence", "STOP"})


class LlmProviderError(RuntimeError):
    """Structured error returned by or raised while calling an LLM provider."""

    def __init__(
        self,
        provider: str,
        message: str,
        status_code: int | None = None,
        retriable: bool = False,
    ) -> None:
        self.provider = provider
        self.message = message
        self.status_code = status_code
        self.retriable = retriable
        super().__init__(f"{provider}: {message}")


def _redact_secret(text: str, secret: str | None = None) -> str:
    redacted = text
    if secret:
        redacted = redacted.replace(secret, "[REDACTED]")
    redacted = re.sub(
        r"(?i)(\b(?:key|api_key|access_token)=)[^&\s'\"<>)]+",
        r"\1[REDACTED]",
        redacted,
    )
    redacted = re.sub(
        r"(?i)((?:authorization|x-api-key|x-goog-api-key)\s*[:=]\s*(?:bearer\s+)?)"
        r"[^\s,;\"'<>]+",
        r"\1[REDACTED]",
        redacted,
    )
    return redacted


def _response_detail(resp: httpx.Response, secret: str | None = None) -> str:
    try:
        text = resp.text
    except Exception:
        text = ""
    # Redact before truncating so a secret straddling the truncation boundary cannot leak.
    text = _redact_secret(" ".join(text.split()), secret)
    if len(text) > 200:
        text = text[:200] + "..."
    return text or _redact_secret(resp.reason_phrase or "", secret)


def _retry_after_seconds(resp: httpx.Response) -> float | None:
    raw = resp.headers.get("retry-after")
    if not raw:
        return None
    try:
        value = float(raw.strip())
    except ValueError:
        return None
    if not math.isfinite(value) or value < 0:
        return None
    return min(value, _MAX_RETRY_AFTER_SECONDS)


async def _maybe_sleep(delay: float, sleep_fn: Callable[[float], Any] | None) -> None:
    if sleep_fn is None:
        await asyncio.sleep(delay)
        return
    result = sleep_fn(delay)
    if inspect.isawaitable(result):
        await result


async def _post_with_retry(
    client: httpx.AsyncClient,
    url: str,
    *,
    provider: str,
    api_key: str | None,
    payload: dict[str, Any],
    headers: dict[str, str] | None = None,
    params: dict[str, str] | None = None,
    max_retries: int = 3,
    backoff_base: float = 0.25,
    sleep_fn: Callable[[float], Any] | None = None,
) -> httpx.Response:
    retries = max(0, max_retries)
    base = max(0.0, backoff_base)
    for attempt in range(retries + 1):
        try:
            resp = await client.post(url, headers=headers, params=params, json=payload)
        except httpx.TransportError as exc:
            if attempt < retries:
                await _maybe_sleep(base * (2**attempt), sleep_fn)
                continue
            detail = _redact_secret(f"{type(exc).__name__}: {exc}", api_key)
            raise LlmProviderError(
                provider=provider,
                message=f"transport error: {detail}",
                status_code=None,
                retriable=True,
            ) from None
        except AnswerError as exc:
            raise LlmProviderError(provider=provider, message=str(exc)) from None
        if resp.status_code in _TRANSIENT_LLM_STATUS_CODES:
            if attempt < retries:
                delay = _retry_after_seconds(resp)
                if delay is None:
                    delay = base * (2**attempt)
                await _maybe_sleep(delay, sleep_fn)
                continue
            detail = _response_detail(resp, api_key)
            raise LlmProviderError(
                provider=provider,
                message=f"HTTP {resp.status_code}: {detail}",
                status_code=resp.status_code,
                retriable=True,
            )
        if resp.status_code >= 400:
            detail = _response_detail(resp, api_key)
            raise LlmProviderError(
                provider=provider,
                message=f"HTTP {resp.status_code}: {detail}",
                status_code=resp.status_code,
                retriable=False,
            )
        return resp
    raise AssertionError("unreachable")  # pragma: no cover


def _parse_json_response(provider: str, resp: httpx.Response, api_key: str | None) -> Any:
    try:
        return resp.json()
    except (ValueError, RecursionError) as exc:
        raise LlmProviderError(
            provider=provider,
            message="invalid JSON response",
            status_code=resp.status_code,
            retriable=False,
        ) from exc


def _payload_error(
    provider: str, data: Any, status_code: int, api_key: str | None
) -> LlmProviderError | None:
    if isinstance(data, dict) and data.get("error") is not None:
        err = data["error"]
        if isinstance(err, dict):
            raw_msg = err.get("message") or err.get("status") or str(err)
        else:
            raw_msg = str(err)
        return LlmProviderError(
            provider=provider,
            message=_redact_secret(f"provider error: {raw_msg}", api_key),
            status_code=status_code,
            retriable=False,
        )
    return None


def _early_end(reason: Any) -> str | None:
    """The reason why an answer is not whole, or None if it is."""
    return None if reason is None or str(reason) in _COMPLETE else str(reason)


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
    if prov not in default_urls:
        allowed = ", ".join(SUPPORTED_PROVIDERS)
        raise ValueError(f"Unsupported LLM provider {prov!r}; expected one of: {allowed}")
    url = (base_url or os.environ.get("EVM_ATLAS_LLM_URL") or default_urls[prov]).rstrip("/")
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
        "llm_base_url": _redact_secret(cfg["base_url"] or "", cfg["api_key"]),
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
            with httpx.Client(timeout=3.0, **LIMITS) as client:
                r = client.get(models_url, headers=headers)
                info["llm_http_status"] = r.status_code
                if r.status_code == 200:
                    info["llm_reachable"] = True
        except Exception as exc:
            message = _redact_secret(str(exc), cfg["api_key"])
            info["llm_error"] = f"{type(exc).__name__}: {message}"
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
    max_retries: int = 3,
    backoff_base: float = 0.25,
    sleep_fn: Callable[[float], Any] | None = None,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    provider = cfg["provider"] or "openai"
    if provider not in SUPPORTED_PROVIDERS:
        raise LlmProviderError(
            provider=provider,
            message="unsupported provider",
            status_code=None,
            retriable=False,
        )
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
        resp = await _post_with_retry(
            client,
            f"{base_url}/v1/messages",
            provider=provider,
            api_key=api_key,
            headers=headers,
            payload=payload,
            max_retries=max_retries,
            backoff_base=backoff_base,
            sleep_fn=sleep_fn,
        )
        data = _parse_json_response(provider, resp, api_key)
        if not isinstance(data, dict):
            raise LlmProviderError(
                provider=provider,
                message="malformed response: expected JSON object",
                status_code=resp.status_code,
                retriable=False,
            )
        err = _payload_error(provider, data, resp.status_code, api_key)
        if err is not None:
            raise err
        content = data.get("content")
        if not isinstance(content, list) or not content:
            raise LlmProviderError(
                provider=provider,
                message="malformed response: missing or empty content",
                status_code=resp.status_code,
                retriable=False,
            )
        text_parts: list[str] = []
        thinking_parts: list[str] = []
        for block in content:
            if not isinstance(block, dict):
                continue
            block_type = block.get("type")
            if block_type == "text":
                block_text = block.get("text")
                if isinstance(block_text, str):
                    text_parts.append(block_text)
            elif block_type == "thinking":
                thinking = block.get("thinking")
                if not isinstance(thinking, str):
                    thinking = block.get("text")
                if isinstance(thinking, str):
                    thinking_parts.append(thinking)
        if not text_parts and not thinking_parts:
            raise LlmProviderError(
                provider=provider,
                message="malformed response: no text or thinking content blocks",
                status_code=resp.status_code,
                retriable=False,
            )
        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        return {
            "content": "\n".join(text_parts),
            "ended_early": _early_end(data.get("stop_reason")),
            "reasoning": "\n".join(thinking_parts),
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
        resp = await _post_with_retry(
            client,
            f"{base_url}/v1beta/models/{model}:generateContent",
            provider=provider,
            api_key=api_key,
            params=params,
            payload=payload,
            max_retries=max_retries,
            backoff_base=backoff_base,
            sleep_fn=sleep_fn,
        )
        data = _parse_json_response(provider, resp, api_key)
        if not isinstance(data, dict):
            raise LlmProviderError(
                provider=provider,
                message="malformed response: expected JSON object",
                status_code=resp.status_code,
                retriable=False,
            )
        err = _payload_error(provider, data, resp.status_code, api_key)
        if err is not None:
            raise err
        candidates = data.get("candidates")
        if not isinstance(candidates, list) or not candidates:
            feedback = data.get("promptFeedback")
            block_reason = feedback.get("blockReason") if isinstance(feedback, dict) else None
            suffix = f" (blockReason={block_reason})" if block_reason else ""
            raise LlmProviderError(
                provider=provider,
                message=f"malformed response: missing or empty candidates{suffix}",
                status_code=resp.status_code,
                retriable=False,
            )
        first = candidates[0]
        if not isinstance(first, dict):
            raise LlmProviderError(
                provider=provider,
                message="malformed response: invalid candidate object",
                status_code=resp.status_code,
                retriable=False,
            )
        candidate_content = first.get("content")
        if not isinstance(candidate_content, dict):
            finish_reason = first.get("finishReason")
            suffix = f" (finishReason={finish_reason})" if finish_reason else ""
            raise LlmProviderError(
                provider=provider,
                message=f"malformed response: candidate has no content{suffix}",
                status_code=resp.status_code,
                retriable=False,
            )
        parts = candidate_content.get("parts")
        if not isinstance(parts, list) or not parts:
            raise LlmProviderError(
                provider=provider,
                message="malformed response: empty candidate content parts",
                status_code=resp.status_code,
                retriable=False,
            )
        part_texts = [
            part["text"]
            for part in parts
            if isinstance(part, dict) and isinstance(part.get("text"), str)
        ]
        if not part_texts:
            raise LlmProviderError(
                provider=provider,
                message="malformed response: no text parts in candidate",
                status_code=resp.status_code,
                retriable=False,
            )
        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        usage = data.get("usageMetadata") if isinstance(data.get("usageMetadata"), dict) else {}
        return {
            "content": "\n".join(part_texts),
            "ended_early": _early_end(first.get("finishReason")),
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

    resp = await _post_with_retry(
        client,
        endpoint,
        provider=provider,
        api_key=api_key,
        headers=headers,
        payload=payload,
        max_retries=max_retries,
        backoff_base=backoff_base,
        sleep_fn=sleep_fn,
    )
    data = _parse_json_response(provider, resp, api_key)
    if not isinstance(data, dict):
        raise LlmProviderError(
            provider=provider,
            message="malformed response: expected JSON object",
            status_code=resp.status_code,
            retriable=False,
        )
    err = _payload_error(provider, data, resp.status_code, api_key)
    if err is not None:
        raise err
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices:
        raise LlmProviderError(
            provider=provider,
            message="malformed response: missing or empty choices",
            status_code=resp.status_code,
            retriable=False,
        )
    first = choices[0]
    if not isinstance(first, dict):
        raise LlmProviderError(
            provider=provider,
            message="malformed response: invalid choice object",
            status_code=resp.status_code,
            retriable=False,
        )
    message = first.get("message")
    if not isinstance(message, dict):
        raise LlmProviderError(
            provider=provider,
            message="malformed response: missing message in choice",
            status_code=resp.status_code,
            retriable=False,
        )
    content_value = message.get("content")
    if content_value is None:
        content_text = ""
    elif isinstance(content_value, str):
        content_text = content_value
    else:
        raise LlmProviderError(
            provider=provider,
            message="malformed response: non-string message content",
            status_code=resp.status_code,
            retriable=False,
        )
    reasoning_value = message.get("reasoning_content")
    if reasoning_value is None:
        reasoning_text = ""
    elif isinstance(reasoning_value, str):
        reasoning_text = reasoning_value
    else:
        raise LlmProviderError(
            provider=provider,
            message="malformed response: non-string reasoning_content",
            status_code=resp.status_code,
            retriable=False,
        )
    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
    prompt_details = usage.get("prompt_tokens_details")
    cached_tokens = (
        prompt_details.get("cached_tokens") if isinstance(prompt_details, dict) else None
    )
    return {
        "content": content_text,
        "ended_early": _early_end(first.get("finish_reason")),
        "reasoning": reasoning_text,
        "prompt_tokens": usage.get("prompt_tokens"),
        "completion_tokens": usage.get("completion_tokens"),
        "cached_tokens": cached_tokens,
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
    """Run async concurrent semantic lifting via any configured LLM provider and persist to SQLite.

    Each answer is stored as soon as it is there, so one that fails costs no other. An answer that is
    empty or ended early is a failure: a stored one counts as done and is never asked for again.
    """
    require_not_blind(db_path, "llm-lift")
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

    def store(r: dict[str, Any]) -> None:
        summary = {"provider": cfg["provider"], "cached_tokens": r.get("cached_tokens")}
        with closing(sqlite3.connect(db_path, timeout=60.0)) as conn, conn:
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
                    json.dumps(summary),
                    r.get("prompt_tokens"),
                    r.get("completion_tokens"),
                    r.get("elapsed_ms"),
                ),
            )

    async with httpx.AsyncClient(timeout=300.0, **ASYNC_LIMITS) as client:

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
            early = out["ended_early"]
            if early is not None or not out["content"].strip():
                what = "is empty" if early is None else f"ended early ({early!r})"
                raise LlmProviderError(cfg["provider"] or "openai", f"the answer {what}")
            row = {"codehash": ch, **out}
            store(row)
            return row

        results = await asyncio.gather(*(run_one(ch) for ch in targets), return_exceptions=True)

    failed = [
        (ch, r) for ch, r in zip(targets, results, strict=True) if isinstance(r, BaseException)
    ]
    if failed:
        ch, first = failed[0]
        raise LlmProviderError(
            cfg["provider"] or "openai",
            f"{len(failed)} of {len(targets)} contracts failed, the others are stored. "
            f"{ch}: {first}",
        ) from first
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
    require_not_blind(db_path, "llm-diagnose")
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

    async with httpx.AsyncClient(timeout=300.0, **ASYNC_LIMITS) as client:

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
