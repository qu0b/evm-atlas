"""Offline unit tests for RPC and LLM hardening using httpx.MockTransport only."""

from __future__ import annotations

import asyncio
import sqlite3
import traceback
from contextlib import closing
from pathlib import Path
from typing import Any

import httpx
import pytest

from evm_atlas import llm
from evm_atlas.rpc import (
    EIP1822_PROXIABLE_SLOT,
    EIP1967_ADMIN_SLOT,
    EIP1967_BEACON_SLOT,
    EIP1967_IMPL_SLOT,
    ZEPPELINOS_IMPL_SLOT,
    ArchiveRpcClient,
    RpcError,
)

ZERO_WORD = "0x" + "0" * 64


def _address_word(address: str) -> str:
    return "0x" + "0" * 24 + address[2:].lower()


def _rpc_client(handler: Any, **kwargs: Any) -> ArchiveRpcClient:
    transport = httpx.MockTransport(handler)
    return ArchiveRpcClient(
        url="http://rpc.example",
        transport=transport,
        **kwargs,
    )


def test_rpc_single_call():
    seen: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        payload = request.read()
        import json

        body = json.loads(payload)
        seen.append(body)
        assert request.url == httpx.URL("http://rpc.example")
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": "0x2a"})

    with _rpc_client(handler) as client:
        assert client.chain_id() == 42

    assert len(seen) == 1
    assert seen[0]["method"] == "eth_chainId"
    assert seen[0]["params"] == []


def test_rpc_retry_recovery_on_transient_status():
    attempts: list[int] = []
    sleeps: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        attempts.append(1)
        body = request.read()
        import json

        payload = json.loads(body)
        if len(attempts) == 1:
            return httpx.Response(429, json={"error": "rate limited"})
        if len(attempts) == 2:
            return httpx.Response(503, json={"error": "unavailable"})
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": payload["id"], "result": "0x1"})

    with _rpc_client(handler, max_retries=3, backoff_base=0.25, sleep_fn=sleeps.append) as client:
        assert client.chain_id() == 1

    assert len(attempts) == 3
    assert sleeps == [0.25, 0.5]


def test_rpc_retries_exhausted_raises_http_status_error():
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(503, json={"error": "down"})

    sleeps: list[float] = []
    with _rpc_client(handler, max_retries=2, backoff_base=0.1, sleep_fn=sleeps.append) as client:
        with pytest.raises(httpx.HTTPStatusError):
            client.chain_id()

    assert calls == 3
    assert sleeps == [0.1, 0.2]


_KEYED_URL = "https://user:password1@node.example/v2/pathkey123?apikey=querykey1&x=1"


@pytest.mark.parametrize("status", [302, 401, 404, 429, 503])
def test_failed_requests_do_not_show_the_url_of_the_node(status):
    """The URL usually contains an API key, and error messages end up in logs and issues."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, headers={"location": _KEYED_URL})

    transport = httpx.MockTransport(handler)
    with ArchiveRpcClient(url=_KEYED_URL, transport=transport, max_retries=0) as client:
        with pytest.raises(httpx.HTTPStatusError) as excinfo:
            client.chain_id()
    assert excinfo.value.response.status_code == status
    shown = "".join(traceback.format_exception(excinfo.value))
    assert str(status) in shown and "node.example" not in shown


def test_malformed_url_is_not_shown():
    for url in ("http://node.example:pathkey123/", "http://node.example/pathkey123\n"):
        with ArchiveRpcClient(url=url, max_retries=0) as client:
            with pytest.raises(ValueError) as excinfo:
                client.chain_id()
        assert "pathkey123" not in "".join(traceback.format_exception(excinfo.value))


@pytest.mark.parametrize("answer", ["single", "batch item", "batch refused"])
def test_errors_from_the_node_do_not_repeat_the_key(answer):
    text = f"no access to {_KEYED_URL}: pathkey123, querykey1, user:password1, password1 (v2, x)"
    error = {"code": -32000, "message": text}

    def handler(request: httpx.Request) -> httpx.Response:
        body = {"jsonrpc": "2.0", "id": 1, "error": error}
        return httpx.Response(200, json=[body] if answer == "batch item" else body)

    transport = httpx.MockTransport(handler)
    with ArchiveRpcClient(url=_KEYED_URL, transport=transport) as client:
        with pytest.raises(RpcError) as excinfo:
            if answer == "single":
                client.chain_id()
            else:
                client.call_batch([("eth_chainId", [])])
    hidden = "[REDACTED]"
    assert excinfo.value.message == (
        f"no access to {hidden}: {hidden}, {hidden}, {hidden}, {hidden} (v2, x)"
    )
    assert excinfo.value.code == -32000


def test_urls_without_a_key_hide_nothing_else():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"error": {"code": 3, "message": "v2: execution reverted"}})

    transport = httpx.MockTransport(handler)
    for url in ("http://127.0.0.1:8545", "http://127.0.0.1:8545/", "http://node.example/v2/"):
        with ArchiveRpcClient(url=url, transport=transport) as client:
            with pytest.raises(RpcError, match="v2: execution reverted"):
                client.chain_id()


def test_call_batch_empty_makes_no_request():
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("empty batch must not issue an HTTP request")

    with _rpc_client(handler) as client:
        assert client.call_batch([]) == []


@pytest.mark.parametrize(
    ("retry_after", "expected_delay"),
    [
        ("2", 2.0),
        ("1.5", 1.5),
        ("-3", 0.25),
        ("999999", 60.0),
        ("soon", 0.25),
        ("nan", 0.25),
        ("inf", 0.25),
    ],
)
def test_rpc_retry_after_parsing_and_cap(retry_after: str, expected_delay: float):
    calls = 0
    sleeps: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(429, headers={"Retry-After": retry_after}, text="slow down")
        import json

        payload = json.loads(request.read())
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": payload["id"], "result": "0x1"})

    with _rpc_client(handler, max_retries=1, backoff_base=0.25, sleep_fn=sleeps.append) as client:
        assert client.chain_id() == 1

    assert calls == 2
    assert sleeps == [expected_delay]


def test_rpc_non_json_error_body_retries():
    calls = 0
    sleeps: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(
                429,
                text="<html>rate limited</html>",
                headers={"content-type": "text/html"},
            )
        if calls == 2:
            return httpx.Response(
                503,
                text="upstream unavailable",
                headers={"content-type": "text/plain"},
            )
        import json

        payload = json.loads(request.read())
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": payload["id"], "result": "0x2a"})

    with _rpc_client(handler, max_retries=2, backoff_base=0.1, sleep_fn=sleeps.append) as client:
        assert client.chain_id() == 42

    assert calls == 3
    assert sleeps == [0.1, 0.2]


def test_rpc_non_json_exhausted_raises_http_status_error():
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(
            503,
            text="<html>down</html>",
            headers={"content-type": "text/html"},
        )

    with _rpc_client(handler, max_retries=0, backoff_base=0.25) as client:
        with pytest.raises(httpx.HTTPStatusError):
            client.chain_id()

    assert calls == 1


def test_call_batch_invalid_responses_raise_rpc_error():
    import json

    def non_list_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": "0x1"})

    with _rpc_client(non_list_handler) as client:
        with pytest.raises(RpcError) as excinfo:
            client.call_batch([("eth_chainId", [])])
    assert excinfo.value.method == "batch"
    assert "batch response list" in excinfo.value.message

    def duplicate_handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.read())
        item = {"jsonrpc": "2.0", "id": payload[0]["id"], "result": "0x1"}
        return httpx.Response(200, json=[item, dict(item)])

    with _rpc_client(duplicate_handler) as client:
        with pytest.raises(RpcError) as dup_err:
            client.call_batch([("eth_chainId", [])])
    assert "duplicate batch response" in dup_err.value.message

    def missing_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=[])

    with _rpc_client(missing_handler) as client:
        with pytest.raises(RpcError) as missing_err:
            client.call_batch([("eth_chainId", [])])
    assert missing_err.value.method == "eth_chainId"
    assert "missing batch response" in missing_err.value.message

    def bad_id_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=[{"jsonrpc": "2.0", "result": "0x1"}])

    with _rpc_client(bad_id_handler) as client:
        with pytest.raises(RpcError) as id_err:
            client.call_batch([("eth_chainId", [])])
    assert "missing id" in id_err.value.message

    def non_json_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="not-json")

    with _rpc_client(non_json_handler) as client:
        with pytest.raises(RpcError) as call_err:
            client.call("eth_chainId", [])
        with pytest.raises(RpcError) as batch_err:
            client.call_batch([("eth_chainId", [])])
    assert "invalid JSON response" in call_err.value.message
    assert "invalid JSON response" in batch_err.value.message


def test_rpc_error_attributes():
    def handler(request: httpx.Request) -> httpx.Response:
        import json

        payload = json.loads(request.read())
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": payload["id"],
                "error": {
                    "code": -32000,
                    "message": "execution reverted",
                    "data": {"reason": "denied"},
                },
            },
        )

    with _rpc_client(handler) as client:
        with pytest.raises(RpcError) as excinfo:
            client.call("eth_call", [])

    err = excinfo.value
    assert isinstance(err, RuntimeError)
    assert err.method == "eth_call"
    assert err.code == -32000
    assert err.message == "execution reverted"
    assert err.data == {"reason": "denied"}
    assert "eth_call" in str(err)


def test_call_batch_out_of_order_response_ordering():
    def handler(request: httpx.Request) -> httpx.Response:
        import json

        payload = json.loads(request.read())
        assert isinstance(payload, list)
        responses = [
            {
                "jsonrpc": "2.0",
                "id": item["id"],
                "result": f"result-{item['method']}",
            }
            for item in reversed(payload)
        ]
        return httpx.Response(200, json=responses)

    with _rpc_client(handler) as client:
        results = client.call_batch(
            [
                ("eth_chainId", []),
                ("eth_blockNumber", []),
                ("eth_gasPrice", []),
            ]
        )

    assert results == ["result-eth_chainId", "result-eth_blockNumber", "result-eth_gasPrice"]


def test_call_batch_per_item_error_raises_rpc_error():
    def handler(request: httpx.Request) -> httpx.Response:
        import json

        payload = json.loads(request.read())
        responses = [
            {"jsonrpc": "2.0", "id": payload[0]["id"], "result": "0x1"},
            {
                "jsonrpc": "2.0",
                "id": payload[1]["id"],
                "error": {"code": -32601, "message": "method not found"},
            },
        ]
        return httpx.Response(200, json=responses)

    with _rpc_client(handler) as client:
        with pytest.raises(RpcError) as excinfo:
            client.call_batch([("eth_chainId", []), ("eth_gasPrice", [])])

    assert excinfo.value.method == "eth_gasPrice"
    assert excinfo.value.code == -32601
    assert excinfo.value.message == "method not found"


def test_get_codes_batch_duplicate_and_mixed_case_addresses():
    import json

    lower = "0x" + "ab" * 20
    mixed = "0x" + "AB" * 20
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.read())
        assert isinstance(payload, list)
        seen.extend(item["params"][0] for item in payload)
        responses = [{"jsonrpc": "2.0", "id": item["id"], "result": "0x6000"} for item in payload]
        return httpx.Response(200, json=list(reversed(responses)))

    with _rpc_client(handler) as client:
        codes = client.get_codes_batch([lower, mixed, lower])

    assert codes == {lower: "0x6000", mixed: "0x6000"}
    assert seen == [lower, mixed, lower]


def test_get_codes_batch():
    addresses = ["0x" + "11" * 20, "0x" + "22" * 20]
    requested_tags: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        import json

        payload = json.loads(request.read())
        assert isinstance(payload, list)
        assert all(item["method"] == "eth_getCode" for item in payload)
        responses = []
        for item in payload:
            addr, tag = item["params"]
            requested_tags.append(tag)
            responses.append(
                {
                    "jsonrpc": "2.0",
                    "id": item["id"],
                    "result": "0x6000" if addr == addresses[0] else "0x6001",
                }
            )
        return httpx.Response(200, json=list(reversed(responses)))

    with _rpc_client(handler) as client:
        assert client.get_codes_batch([], block=123) == {}
        codes = client.get_codes_batch(addresses, block=123)

    assert codes == {addresses[0]: "0x6000", addresses[1]: "0x6001"}
    assert requested_tags == ["0x7b", "0x7b"]


def test_probe_proxy_details_eip1967_impl_and_admin():
    impl = "0x" + "aa" * 20
    admin = "0x" + "dd" * 20

    def handler(request: httpx.Request) -> httpx.Response:
        import json

        payload = json.loads(request.read())
        assert payload["method"] == "eth_getStorageAt"
        slot = payload["params"][1]
        if slot == EIP1967_IMPL_SLOT:
            result = _address_word(impl)
        elif slot == EIP1967_ADMIN_SLOT:
            result = _address_word(admin)
        else:
            result = ZERO_WORD
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": payload["id"], "result": result})

    with _rpc_client(handler) as client:
        details = client.probe_proxy_details("0x" + "01" * 20)
        assert client.probe_proxy_impl("0x" + "01" * 20) == impl

    assert details["implementation"] == impl
    assert details["eip1967_impl"] == impl
    assert details["eip1967_admin"] == admin
    assert details["eip1967_beacon"] is None
    assert details["eip1967_beacon_impl"] is None
    assert details["eip1822_proxiable"] is None
    assert details["zeppelinos_impl"] is None


def test_probe_proxy_details_eip1967_beacon_resolution():
    beacon = "0x" + "bb" * 20
    resolved = "0x" + "cc" * 20
    call_seen: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        import json

        payload = json.loads(request.read())
        if payload["method"] == "eth_getStorageAt":
            slot = payload["params"][1]
            result = _address_word(beacon) if slot == EIP1967_BEACON_SLOT else ZERO_WORD
        elif payload["method"] == "eth_call":
            call_seen.append(payload["params"][0])
            assert payload["params"][1] == "latest"
            result = _address_word(resolved)
        else:
            raise AssertionError(f"unexpected method {payload['method']}")
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": payload["id"], "result": result})

    with _rpc_client(handler) as client:
        details = client.probe_proxy_details("0x" + "02" * 20)
        assert client.probe_proxy_impl("0x" + "02" * 20) == resolved

    assert call_seen == [{"to": beacon, "data": "0x5c60da1b"}] * 2
    assert details["implementation"] == resolved
    assert details["eip1967_impl"] is None
    assert details["eip1967_beacon"] == beacon
    assert details["eip1967_beacon_impl"] == resolved


@pytest.mark.parametrize(
    ("raw_word", "expected"),
    [
        ("0x1234", "0x" + "0" * 36 + "1234"),
        ("0x" + "ab" * 20, "0x" + "ab" * 20),
        ("0x" + "00" * 12 + "AB" * 20, "0x" + "ab" * 20),
        ("0x0", None),
        (ZERO_WORD, None),
        ("0x", None),
        ("0xzz", None),
        ("0x" + "1" + "0" * 63, None),
    ],
)
def test_probe_proxy_impl_decodes_short_and_padded_words(raw_word: str, expected: str | None):
    import json

    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.read())
        slot = payload["params"][1]
        result = raw_word if slot == EIP1967_IMPL_SLOT else ZERO_WORD
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": payload["id"], "result": result})

    with _rpc_client(handler) as client:
        assert client.probe_proxy_impl("0x" + "05" * 20) == expected


def test_probe_proxy_beacon_revert_or_empty_falls_back_to_legacy_slot():
    import json

    beacon = "0x" + "bb" * 20
    legacy = "0x" + "44" * 20

    for mode in ("revert", "empty"):

        def handler(request: httpx.Request, mode: str = mode) -> httpx.Response:
            payload = json.loads(request.read())
            if payload["method"] == "eth_getStorageAt":
                slot = payload["params"][1]
                if slot == EIP1967_BEACON_SLOT:
                    result = _address_word(beacon)
                elif slot == ZEPPELINOS_IMPL_SLOT:
                    result = _address_word(legacy)
                else:
                    result = ZERO_WORD
                return httpx.Response(
                    200, json={"jsonrpc": "2.0", "id": payload["id"], "result": result}
                )
            if mode == "revert":
                return httpx.Response(
                    200,
                    json={
                        "jsonrpc": "2.0",
                        "id": payload["id"],
                        "error": {"code": 3, "message": "execution reverted"},
                    },
                )
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": payload["id"], "result": "0x"})

        with _rpc_client(handler) as client:
            details = client.probe_proxy_details("0x" + "06" * 20)

        assert details["eip1967_beacon"] == beacon
        assert details["eip1967_beacon_impl"] is None
        assert details["implementation"] == legacy


@pytest.mark.parametrize(
    ("slot", "key", "address"),
    [
        (EIP1822_PROXIABLE_SLOT, "eip1822_proxiable", "0x" + "33" * 20),
        (ZEPPELINOS_IMPL_SLOT, "zeppelinos_impl", "0x" + "44" * 20),
    ],
)
def test_probe_proxy_details_fallback_slots(slot: str, key: str, address: str):
    def handler(request: httpx.Request) -> httpx.Response:
        import json

        payload = json.loads(request.read())
        result = _address_word(address) if payload["params"][1] == slot else ZERO_WORD
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": payload["id"], "result": result})

    with _rpc_client(handler) as client:
        details = client.probe_proxy_details("0x" + "03" * 20)
        assert client.probe_proxy_impl("0x" + "03" * 20) == address

    assert details[key] == address
    assert details["implementation"] == address


def test_probe_proxy_details_non_proxy():
    methods: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        import json

        payload = json.loads(request.read())
        methods.append(payload["method"])
        return httpx.Response(
            200,
            json={"jsonrpc": "2.0", "id": payload["id"], "result": ZERO_WORD},
        )

    with _rpc_client(handler) as client:
        details = client.probe_proxy_details("0x" + "04" * 20)
        assert client.probe_proxy_impl("0x" + "04" * 20) is None

    assert all(value is None for value in details.values())
    assert "eth_call" not in methods


def _chat_cfg(provider: str, model: str = "test-model") -> dict[str, str | None]:
    default_urls = {
        "openai": "https://llm.example",
        "anthropic": "https://anthropic.example",
        "gemini": "https://gemini.example",
    }
    return {
        "provider": provider,
        "base_url": default_urls[provider],
        "model": model,
        "api_key": "test-dummy-token",
    }


def _run_chat(
    handler: Any,
    cfg: dict[str, str | None],
    **kwargs: Any,
) -> dict[str, Any]:
    async def run() -> dict[str, Any]:
        transport = httpx.MockTransport(handler)
        async with httpx.AsyncClient(transport=transport) as client:
            return await llm._chat_complete(
                client=client,
                cfg=cfg,
                system_prompt="system",
                user_prompt="user",
                **kwargs,
            )

    return asyncio.run(run())


def test_resolve_llm_config_env_precedence(monkeypatch: pytest.MonkeyPatch):
    for key in (
        "EVM_ATLAS_LLM_PROVIDER",
        "EVM_ATLAS_LLM_URL",
        "EVM_ATLAS_LLM_MODEL",
        "EVM_ATLAS_LLM_API_KEY",
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "OPENROUTER_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("EVM_ATLAS_LLM_PROVIDER", "anthropic")
    monkeypatch.setenv("EVM_ATLAS_LLM_URL", "https://env.example/custom/")
    monkeypatch.setenv("EVM_ATLAS_LLM_MODEL", "env-model")
    monkeypatch.setenv("EVM_ATLAS_LLM_API_KEY", "env-token")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "provider-fallback-token")

    cfg = llm.resolve_llm_config()
    assert cfg == {
        "provider": "anthropic",
        "base_url": "https://env.example/custom",
        "model": "env-model",
        "api_key": "env-token",
    }

    override = llm.resolve_llm_config(
        provider="gemini",
        base_url="https://override.example/v1/",
        model="explicit-model",
        api_key="explicit-token",
    )
    assert override == {
        "provider": "gemini",
        "base_url": "https://override.example/v1",
        "model": "explicit-model",
        "api_key": "explicit-token",
    }

    monkeypatch.delenv("EVM_ATLAS_LLM_API_KEY")
    fallback = llm.resolve_llm_config(provider="anthropic")
    assert fallback["api_key"] == "provider-fallback-token"


def test_resolve_llm_config_invalid_provider():
    with pytest.raises(ValueError, match="Unsupported LLM provider"):
        llm.resolve_llm_config(provider="bogus", api_key="test-dummy-token")


def test_check_llm_status_never_exposes_api_key(monkeypatch: pytest.MonkeyPatch):
    secret = "test-dummy-token"
    for key in ("EVM_ATLAS_LLM_URL", "EVM_ATLAS_LLM_MODEL", "OPENAI_API_KEY"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("EVM_ATLAS_LLM_PROVIDER", "openai")
    monkeypatch.setenv("EVM_ATLAS_LLM_API_KEY", secret)
    real_client = httpx.Client
    seen_headers: dict[str, str] = {}

    def ok_handler(request: httpx.Request) -> httpx.Response:
        seen_headers["authorization"] = request.headers.get("authorization", "")
        return httpx.Response(200, json={"data": []})

    def fake_ok_client(*args: Any, **kwargs: Any) -> httpx.Client:
        kwargs["transport"] = httpx.MockTransport(ok_handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr(llm.httpx, "Client", fake_ok_client)
    info = llm.check_llm_status()
    assert info["api_key_configured"] is True
    assert info["llm_reachable"] is True
    assert secret not in repr(info)
    assert secret not in str(info)
    assert seen_headers["authorization"] == f"Bearer {secret}"

    def fail_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"connection failed using {secret}")

    def fake_fail_client(*args: Any, **kwargs: Any) -> httpx.Client:
        kwargs["transport"] = httpx.MockTransport(fail_handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr(llm.httpx, "Client", fake_fail_client)
    failed_info = llm.check_llm_status()
    assert failed_info["llm_reachable"] is False
    assert secret not in repr(failed_info)
    assert "[REDACTED]" in failed_info["llm_error"]


def test_chat_complete_openai():
    requests_seen: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        import json

        body = json.loads(request.read())
        requests_seen.append(body)
        assert request.url == httpx.URL("https://llm.example/v1/chat/completions")
        assert request.headers["authorization"] == "Bearer test-dummy-token"
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": "pong",
                            "reasoning_content": "thought",
                        }
                    }
                ],
                "usage": {
                    "prompt_tokens": 11,
                    "completion_tokens": 7,
                    "prompt_tokens_details": {"cached_tokens": 3},
                },
            },
        )

    result = _run_chat(handler, _chat_cfg("openai"))
    assert result["content"] == "pong"
    assert result["reasoning"] == "thought"
    assert result["prompt_tokens"] == 11
    assert result["completion_tokens"] == 7
    assert result["cached_tokens"] == 3
    assert isinstance(result["elapsed_ms"], int)
    assert requests_seen[0]["model"] == "test-model"
    assert requests_seen[0]["reasoning_effort"] == "low"


def test_chat_complete_anthropic_mixed_thinking_and_text_blocks():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url == httpx.URL("https://anthropic.example/v1/messages")
        assert request.headers["x-api-key"] == "test-dummy-token"
        return httpx.Response(
            200,
            json={
                "content": [
                    {"type": "thinking", "thinking": "step by step"},
                    {"type": "text", "text": "hello"},
                    {"type": "redacted_thinking", "data": "opaque"},
                    {"type": "text", "text": "world"},
                ],
                "usage": {
                    "input_tokens": 10,
                    "output_tokens": 5,
                    "cache_read_input_tokens": 2,
                },
            },
        )

    result = _run_chat(handler, _chat_cfg("anthropic"))
    assert result["content"] == "hello\nworld"
    assert result["reasoning"] == "step by step"
    assert result["prompt_tokens"] == 10
    assert result["completion_tokens"] == 5
    assert result["cached_tokens"] == 2


def test_chat_complete_gemini():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1beta/models/gemini-test:generateContent"
        assert request.url.params.get("key") == "test-dummy-token"
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {"text": "hi"},
                                {"text": "there"},
                            ]
                        }
                    }
                ],
                "usageMetadata": {
                    "promptTokenCount": 4,
                    "candidatesTokenCount": 2,
                    "cachedContentTokenCount": 1,
                },
            },
        )

    result = _run_chat(handler, _chat_cfg("gemini", model="gemini-test"))
    assert result["content"] == "hi\nthere"
    assert result["reasoning"] == ""
    assert result["prompt_tokens"] == 4
    assert result["completion_tokens"] == 2
    assert result["cached_tokens"] == 1


def test_chat_complete_retries_429_with_retry_after():
    calls = 0
    delays: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(
                429,
                headers={"Retry-After": "1.5"},
                json={"error": "slow down"},
            )
        import json

        body = json.loads(request.read())
        return httpx.Response(
            200,
            json={
                "id": body.get("model"),
                "choices": [{"message": {"content": "ok"}}],
            },
        )

    async def fake_sleep(delay: float) -> None:
        delays.append(delay)

    result = _run_chat(
        handler,
        _chat_cfg("openai"),
        max_retries=3,
        backoff_base=0.25,
        sleep_fn=fake_sleep,
    )
    assert result["content"] == "ok"
    assert calls == 2
    assert delays == [1.5]


def test_chat_complete_retries_transport_error():
    calls = 0
    delays: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise httpx.ConnectError("temporary network failure")
        import json

        body = json.loads(request.read())
        return httpx.Response(
            200,
            json={"id": body.get("model"), "choices": [{"message": {"content": "recovered"}}]},
        )

    async def fake_sleep(delay: float) -> None:
        delays.append(delay)

    result = _run_chat(
        handler,
        _chat_cfg("openai"),
        max_retries=2,
        backoff_base=0.25,
        sleep_fn=fake_sleep,
    )
    assert result["content"] == "recovered"
    assert calls == 2
    assert delays == [0.25]


def test_chat_complete_exhausted_transient_retries():
    calls = 0
    delays: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(503, text=f"service unavailable {calls}")

    async def fake_sleep(delay: float) -> None:
        delays.append(delay)

    with pytest.raises(llm.LlmProviderError) as excinfo:
        _run_chat(
            handler,
            _chat_cfg("openai"),
            max_retries=2,
            backoff_base=0.25,
            sleep_fn=fake_sleep,
        )

    err = excinfo.value
    assert err.provider == "openai"
    assert err.status_code == 503
    assert err.retriable is True
    assert calls == 3
    assert delays == [0.25, 0.5]


def test_chat_complete_retry_after_parsing_and_cap():
    import json

    for retry_after, expected_delay in [
        ("2", 2.0),
        ("1.5", 1.5),
        ("-1", 0.25),
        ("999999", 60.0),
        ("later", 0.25),
        ("nan", 0.25),
        ("inf", 0.25),
    ]:
        calls = 0
        delays: list[float] = []

        def handler(request: httpx.Request, retry_after: str = retry_after) -> httpx.Response:
            nonlocal calls
            calls += 1
            if calls == 1:
                return httpx.Response(429, headers={"Retry-After": retry_after}, text="slow down")
            body = json.loads(request.read())
            return httpx.Response(
                200,
                json={"id": body.get("model"), "choices": [{"message": {"content": "ok"}}]},
            )

        async def fake_sleep(delay: float, delays: list[float] = delays) -> None:
            delays.append(delay)

        result = _run_chat(
            handler,
            _chat_cfg("openai"),
            max_retries=1,
            backoff_base=0.25,
            sleep_fn=fake_sleep,
        )
        assert result["content"] == "ok"
        assert calls == 2
        assert delays == [expected_delay]


def test_chat_complete_max_retries_zero():
    calls = 0
    delays: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(503, text="unavailable")

    async def fake_sleep(delay: float) -> None:
        delays.append(delay)

    with pytest.raises(llm.LlmProviderError) as excinfo:
        _run_chat(
            handler,
            _chat_cfg("openai"),
            max_retries=0,
            backoff_base=0.25,
            sleep_fn=fake_sleep,
        )

    err = excinfo.value
    assert err.provider == "openai"
    assert err.status_code == 503
    assert err.retriable is True
    assert calls == 1
    assert delays == []


def test_gemini_transport_error_never_leaks_query_key():
    secret = "test-dummy-token"

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"failed contacting {request.url}")

    with pytest.raises(llm.LlmProviderError) as excinfo:
        _run_chat(
            handler,
            _chat_cfg("gemini", model="gemini-test"),
            max_retries=0,
            sleep_fn=lambda _: None,
        )

    err = excinfo.value
    assert err.provider == "gemini"
    assert err.status_code is None
    assert err.retriable is True
    assert secret not in err.message
    assert secret not in str(err)
    assert "[REDACTED]" in err.message
    assert err.__cause__ is None


def test_response_body_redaction_before_truncation():
    secret = "test-dummy-token-0123456789"
    body = "a" * 190 + secret + "b" * 50
    cfg = _chat_cfg("openai")
    cfg["api_key"] = secret

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, text=body)

    with pytest.raises(llm.LlmProviderError) as excinfo:
        _run_chat(handler, cfg)

    err = excinfo.value
    assert err.status_code == 400
    assert secret not in err.message
    assert secret[:10] not in err.message
    assert "[REDACTED]" in err.message


def test_response_detail_redacts_authorization_header():
    token = "dummy-" + "secret-value"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, text=f"Authorization: Bearer {token}")

    with pytest.raises(llm.LlmProviderError) as excinfo:
        _run_chat(handler, _chat_cfg("openai"))

    assert token not in excinfo.value.message
    assert "[REDACTED]" in excinfo.value.message


def test_chat_complete_anthropic_thinking_only():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "content": [{"type": "thinking", "thinking": "only thought"}],
                "usage": {"input_tokens": 1, "output_tokens": 2},
            },
        )

    result = _run_chat(handler, _chat_cfg("anthropic"))
    assert result["content"] == ""
    assert result["reasoning"] == "only thought"
    assert result["prompt_tokens"] == 1
    assert result["completion_tokens"] == 2


def test_chat_complete_openai_none_content():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": None, "reasoning_content": None}}]},
        )

    result = _run_chat(handler, _chat_cfg("openai"))
    assert result["content"] == ""
    assert result["reasoning"] == ""


def test_chat_complete_invalid_json_raises_provider_error():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="not-json")

    with pytest.raises(llm.LlmProviderError) as excinfo:
        _run_chat(handler, _chat_cfg("openai"))

    assert excinfo.value.status_code == 200
    assert excinfo.value.retriable is False
    assert "invalid JSON response" in excinfo.value.message


def test_check_llm_status_gemini_never_exposes_api_key(monkeypatch: pytest.MonkeyPatch):
    secret = "test-dummy-token"
    for key in (
        "EVM_ATLAS_LLM_PROVIDER",
        "EVM_ATLAS_LLM_URL",
        "EVM_ATLAS_LLM_MODEL",
        "EVM_ATLAS_LLM_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("EVM_ATLAS_LLM_PROVIDER", "gemini")
    monkeypatch.setenv("EVM_ATLAS_LLM_API_KEY", secret)

    info = llm.check_llm_status()
    assert info["api_key_configured"] is True
    assert info["llm_reachable"] is True
    assert secret not in repr(info)
    assert secret not in str(info)


def test_chat_complete_malformed_responses_raise_provider_error():
    def openai_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"choices": []})

    with pytest.raises(llm.LlmProviderError) as openai_err:
        _run_chat(openai_handler, _chat_cfg("openai"))
    assert openai_err.value.provider == "openai"
    assert openai_err.value.status_code == 200
    assert openai_err.value.retriable is False
    assert "choices" in openai_err.value.message

    def anthropic_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"error": {"message": "bad request"}})

    with pytest.raises(llm.LlmProviderError) as anthropic_err:
        _run_chat(anthropic_handler, _chat_cfg("anthropic"))
    assert anthropic_err.value.provider == "anthropic"
    assert "provider error: bad request" in anthropic_err.value.message

    def gemini_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"candidates": [], "promptFeedback": {"blockReason": "SAFETY"}},
        )

    with pytest.raises(llm.LlmProviderError) as gemini_err:
        _run_chat(gemini_handler, _chat_cfg("gemini"))
    assert gemini_err.value.provider == "gemini"
    assert "SAFETY" in gemini_err.value.message


def test_chat_complete_non_transient_error_and_secret_redaction():
    secret = "test-dummy-token"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, text=f"invalid key {secret}")

    with pytest.raises(llm.LlmProviderError) as excinfo:
        _run_chat(handler, _chat_cfg("openai"))

    err = excinfo.value
    assert err.provider == "openai"
    assert err.status_code == 401
    assert err.retriable is False
    assert secret not in err.message
    assert secret not in str(err)
    assert "[REDACTED]" in err.message


LIFTED = "```solidity\ncontract C {}\n```"


def _openai_answer(content: str | None, reason: Any) -> dict[str, Any]:
    return {"choices": [{"message": {"content": content}, "finish_reason": reason}]}


def _anthropic_answer(content: str | None, reason: Any) -> dict[str, Any]:
    reasons = {"stop": "end_turn", "length": "max_tokens", "content_filter": "refusal"}
    blocks = [{"type": "thinking", "thinking": "a plan"}]
    blocks += [{"type": "text", "text": content}] if content else []
    return {"content": blocks, "stop_reason": reasons.get(str(reason), reason)}


def _gemini_answer(content: str | None, reason: Any) -> dict[str, Any]:
    reasons = {"stop": "STOP", "length": "MAX_TOKENS", "content_filter": "SAFETY"}
    parts, reason = [{"text": content or ""}], reasons.get(str(reason), reason)
    return {"candidates": [{"content": {"parts": parts}, "finishReason": reason}]}


each_provider = pytest.mark.parametrize(
    ("provider", "answer"),
    [("openai", _openai_answer), ("anthropic", _anthropic_answer), ("gemini", _gemini_answer)],
)


@each_provider
def test_a_reason_that_is_no_text_is_an_early_end(provider: str, answer: Any):
    for reason, early in [
        ("stop", None),
        (None, None),
        (["stop"], "['stop']"),
        ({"stop": 1}, "{'stop': 1}"),
        (0, "0"),
        ("", ""),
    ]:
        body = answer(LIFTED, reason)
        out = _run_chat(lambda _, body=body: httpx.Response(200, json=body), _chat_cfg(provider))
        assert (out["content"], out["ended_early"]) == (LIFTED, early)


@each_provider
def test_only_whole_answers_are_stored_and_a_failure_costs_no_other(
    provider: str, answer: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    answers = {
        "0xa": (200, answer(LIFTED, "stop")),
        "0xb": (200, answer(LIFTED[:20], "length")),
        "0xc": (200, answer(None, "length")),
        "0xd": (200, answer(None, "stop")),
        "0xe": (400, {"error": {"message": "too long"}}),
        "0xf": (200, answer(LIFTED, "stop")),
        "0x1": (200, answer(LIFTED[:20], "content_filter")),
        "0x2": (200, answer(LIFTED[:20], "")),
    }
    asked: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        text = request.read().decode()
        codehash = next(ch for ch in answers if f"codehash={ch}" in text)
        asked.append(codehash)
        status, body = answers[codehash]
        return httpx.Response(status, json=body)

    real = httpx.AsyncClient
    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(llm.httpx, "AsyncClient", lambda **_: real(transport=transport))
    monkeypatch.setattr(llm, "find_rust_cli", lambda: Path("unused"))
    monkeypatch.setattr(llm, "_build_contract_prompt", lambda _cli, _db, ch: f"codehash={ch}")
    db = tmp_path / "catalog.db"
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute("CREATE TABLE bytecodes (codehash TEXT PRIMARY KEY, raw_len INTEGER)")
        conn.execute(
            """CREATE TABLE decompilations (codehash TEXT, pass_name TEXT, model TEXT,
               reasoning_effort TEXT, source_code TEXT NOT NULL, summary_json TEXT,
               prompt_tokens INTEGER, completion_tokens INTEGER, elapsed_ms INTEGER,
               created_at TEXT, PRIMARY KEY (codehash, pass_name, model))"""
        )
        conn.executemany("INSERT INTO bytecodes VALUES (?, 1)", [(ch,) for ch in answers])

    def lift() -> None:
        asyncio.run(
            llm.batch_lift_contracts(
                db, provider=provider, base_url="http://llm.example", model="m", api_key="k"
            )
        )

    with pytest.raises(llm.LlmProviderError, match="6 of 8 contracts failed, the others are"):
        lift()
    with closing(sqlite3.connect(db)) as conn:
        stored = conn.execute("SELECT codehash, source_code FROM decompilations ORDER BY 1")
        assert stored.fetchall() == [("0xa", LIFTED), ("0xf", LIFTED)]
    # The next run asks for the rest only.
    failed = ["0x1", "0x2", "0xb", "0xc", "0xd", "0xe"]
    asked.clear()
    answers.update({ch: (200, answer(LIFTED, "stop")) for ch in failed})
    lift()
    assert sorted(asked) == failed
