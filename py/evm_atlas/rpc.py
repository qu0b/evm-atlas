"""Minimal JSON-RPC client for an Ethereum archive RPC endpoint (defaults to ETH_RPC_URL or http://127.0.0.1:8545)."""

from __future__ import annotations

import math
import os
import re
import time
from collections.abc import Callable
from typing import Any

import httpx

from .limits import LIMITS, AnswerError

DEFAULT_RPC_URL = "http://127.0.0.1:8545"

EIP1967_IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
EIP1967_BEACON_SLOT = "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50"
EIP1967_ADMIN_SLOT = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
EIP1822_PROXIABLE_SLOT = "0xc5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7"
ZEPPELINOS_IMPL_SLOT = "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3"

_TRANSIENT_STATUS_CODES = frozenset({429, 502, 503, 504})
_MAX_RETRY_AFTER_SECONDS = 60.0
# Shorter parts of a URL ("v2", "rpc") are no keys, and hiding them would garble other messages.
_MIN_SECRET_LEN = 8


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


class RpcError(RuntimeError):
    """Structured JSON-RPC error with method/code/message/data metadata."""

    def __init__(
        self,
        method: str,
        message: str,
        code: int | None = None,
        data: Any = None,
    ) -> None:
        self.method = method
        self.code = code
        self.message = message
        self.data = data
        detail = f"RPC error for {method}: {message}"
        if code is not None:
            detail += f" (code {code})"
        super().__init__(detail)


def _url_secrets(url: str) -> list[str]:
    """The URL and the parts of it that may be a key (login, path, query), longest first."""
    host, *tail = re.split(r"[/?#&]", url.split("://", 1)[-1])
    login = host.rpartition("@")[0]
    parts = {login, *login.split(":"), *tail, *(field.partition("=")[2] for field in tail)}
    return sorted({url, *(p for p in parts if len(p) >= _MIN_SECRET_LEN)}, key=len, reverse=True)


def _decode_address_word(raw: Any) -> str | None:
    """Decode a 32-byte ABI/storage word into a lowercase 0x-prefixed address.

    Accepts full 32-byte padded words as well as short/unpadded hex values, while
    rejecting non-hex input, values with nonzero upper 96 bits, and zero words.
    """
    if not isinstance(raw, str) or raw[:2].lower() != "0x":
        return None
    body = raw[2:]
    if not body or len(body) > 64:
        return None
    if any(ch not in "0123456789abcdefABCDEF" for ch in body):
        return None
    value = int(body, 16)
    if value == 0 or value >= 1 << 160:
        return None
    return f"0x{value:040x}"


def _parse_rpc_error(method: str, error: Any) -> RpcError:
    if isinstance(error, dict):
        code = error.get("code")
        if not isinstance(code, int):
            code = None
        message = error.get("message")
        message_str = str(message) if message is not None else "unknown RPC error"
        return RpcError(method=method, message=message_str, code=code, data=error.get("data"))
    return RpcError(method=method, message=str(error))


class ArchiveRpcClient:
    def __init__(
        self,
        url: str | None = None,
        timeout: float = 60.0,
        max_retries: int = 3,
        backoff_base: float = 0.25,
        transport: httpx.BaseTransport | None = None,
        sleep_fn: Callable[[float], Any] | None = None,
    ) -> None:
        self.url = url or os.environ.get("ETH_RPC_URL") or DEFAULT_RPC_URL
        self.max_retries = max(0, max_retries)
        self.backoff_base = max(0.0, backoff_base)
        self._sleep_fn = sleep_fn or time.sleep
        self._client = httpx.Client(timeout=timeout, transport=transport, **LIMITS)
        self._secrets = _url_secrets(self.url)
        self._req_id = 0

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> ArchiveRpcClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _sleep_delay(self, delay: float) -> None:
        if delay > 0:
            self._sleep_fn(delay)

    def _sleep_backoff(self, attempt: int) -> None:
        self._sleep_delay(self.backoff_base * (2**attempt))

    def _rpc_error(self, method: str, error: Any) -> RpcError:
        """An error the node reported. Some nodes repeat the URL or the key in its text."""
        parsed = _parse_rpc_error(method, error)
        message = parsed.message
        for secret in self._secrets:
            message = message.replace(secret, "[REDACTED]")
        return RpcError(method=method, message=message, code=parsed.code, data=parsed.data)

    def _post(self, method: str, payload: Any) -> httpx.Response:
        for attempt in range(self.max_retries + 1):
            try:
                resp = self._client.post(self.url, json=payload)
            except httpx.TransportError:
                if attempt < self.max_retries:
                    self._sleep_backoff(attempt)
                    continue
                raise
            except AnswerError as exc:
                raise RpcError(method=method, message=str(exc)) from None
            except httpx.InvalidURL:
                raise ValueError("the RPC URL is not a valid URL") from None
            if resp.status_code in _TRANSIENT_STATUS_CODES and attempt < self.max_retries:
                delay = _retry_after_seconds(resp)
                if delay is None:
                    delay = self.backoff_base * (2**attempt)
                self._sleep_delay(delay)
                continue
            if resp.status_code == 413:
                # That is about this request, and the node is fine. A smaller one can work.
                raise RpcError(method=method, message="the request is too large", code=413)
            if not resp.is_success:
                # `raise_for_status` would put the URL, and with it an API key, into the message.
                raise httpx.HTTPStatusError(
                    f"the RPC node answered HTTP {resp.status_code}",
                    request=resp.request,
                    response=resp,
                )
            return resp
        raise AssertionError("unreachable")  # pragma: no cover

    def call(self, method: str, params: list[Any]) -> Any:
        self._req_id += 1
        payload = {"jsonrpc": "2.0", "id": self._req_id, "method": method, "params": params}
        resp = self._post(method, payload)
        try:
            data = resp.json()
        except (ValueError, RecursionError) as exc:
            raise RpcError(method=method, message="invalid JSON response") from exc
        if not isinstance(data, dict):
            raise RpcError(method=method, message="invalid JSON-RPC response")
        if "error" in data and data["error"] is not None:
            raise self._rpc_error(method, data["error"])
        if "result" not in data:
            raise RpcError(method=method, message="missing result in JSON-RPC response")
        return data["result"]

    def call_batch(self, calls: list[tuple[str, list[Any]]]) -> list[Any]:
        """Send a JSON-RPC 2.0 batch and return results in the same order as `calls`."""
        if not calls:
            return []
        payload = []
        expected: list[tuple[str, int]] = []
        for method, params in calls:
            self._req_id += 1
            request_id = self._req_id
            expected.append((method, request_id))
            payload.append({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params})
        resp = self._post("batch", payload)
        try:
            data = resp.json()
        except (ValueError, RecursionError) as exc:
            raise RpcError(method="batch", message="invalid JSON response") from exc
        if isinstance(data, dict):
            if data.get("error") is not None:
                method = expected[0][0] if len(expected) == 1 else "batch"
                raise self._rpc_error(method, data["error"])
            raise RpcError(method="batch", message="expected a batch response list")
        if not isinstance(data, list):
            raise RpcError(method="batch", message="invalid JSON-RPC batch response")
        by_id: dict[Any, dict[str, Any]] = {}
        for item in data:
            if not isinstance(item, dict):
                raise RpcError(method="batch", message="invalid batch response item")
            if "id" not in item:
                raise RpcError(method="batch", message="batch response item missing id")
            item_id = item["id"]
            if isinstance(item_id, bool) or not isinstance(item_id, (int, str)):
                raise RpcError(method="batch", message="invalid batch response id")
            if item_id in by_id:
                raise RpcError(
                    method="batch", message=f"duplicate batch response for id {item_id!r}"
                )
            by_id[item_id] = item
        results: list[Any] = []
        for method, request_id in expected:
            item = by_id.get(request_id)
            if item is None:
                raise RpcError(method=method, message=f"missing batch response for id {request_id}")
            if item.get("error") is not None:
                raise self._rpc_error(method, item["error"])
            if "result" not in item:
                raise RpcError(method=method, message="missing result in batch response")
            results.append(item["result"])
        return results

    def chain_id(self) -> int:
        return int(self.call("eth_chainId", []), 16)

    def block_number(self) -> int:
        return int(self.call("eth_blockNumber", []), 16)

    def get_code(self, address: str, block: str | int = "latest") -> str:
        tag = hex(block) if isinstance(block, int) else block
        return self.call("eth_getCode", [address, tag])

    def get_codes_batch(self, addresses: list[str], block: str | int = "latest") -> dict[str, str]:
        if not addresses:
            return {}
        tag = hex(block) if isinstance(block, int) else block
        calls = [("eth_getCode", [address, tag]) for address in addresses]
        codes = self.call_batch(calls)
        return dict(zip(addresses, codes, strict=True))

    def get_storage_at(self, address: str, slot: str, block: str | int = "latest") -> str:
        tag = hex(block) if isinstance(block, int) else block
        return self.call("eth_getStorageAt", [address, slot, tag])

    def probe_proxy_details(
        self, address: str, block: str | int = "latest"
    ) -> dict[str, str | None]:
        """Probe standard proxy slots and resolve beacon implementations via EIP-1967."""
        impl = _decode_address_word(self.get_storage_at(address, EIP1967_IMPL_SLOT, block))
        beacon = _decode_address_word(self.get_storage_at(address, EIP1967_BEACON_SLOT, block))
        beacon_impl: str | None = None
        if beacon is not None:
            tag = hex(block) if isinstance(block, int) else block
            try:
                raw_impl = self.call("eth_call", [{"to": beacon, "data": "0x5c60da1b"}, tag])
            except RpcError:
                raw_impl = None
            beacon_impl = _decode_address_word(raw_impl)
        admin = _decode_address_word(self.get_storage_at(address, EIP1967_ADMIN_SLOT, block))
        eip1822 = _decode_address_word(self.get_storage_at(address, EIP1822_PROXIABLE_SLOT, block))
        oz_impl = _decode_address_word(self.get_storage_at(address, ZEPPELINOS_IMPL_SLOT, block))

        resolved = impl or beacon_impl or eip1822 or oz_impl
        return {
            "implementation": resolved,
            "eip1967_impl": impl,
            "eip1967_beacon": beacon,
            "eip1967_beacon_impl": beacon_impl,
            "eip1967_admin": admin,
            "eip1822_proxiable": eip1822,
            "zeppelinos_impl": oz_impl,
        }

    def probe_proxy_impl(self, address: str, block: str | int = "latest") -> str | None:
        return self.probe_proxy_details(address, block)["implementation"]

    def scan_block_creations(self, block_number: int) -> list[dict[str, Any]]:
        """Return top-level contract creations (`to == None`) from a block via receipt lookup."""
        blk = self.call("eth_getBlockByNumber", [hex(block_number), True])
        if not blk:
            return []
        created: list[dict[str, Any]] = []
        for tx in blk.get("transactions", []):
            if tx.get("to") is None:
                receipt = self.call("eth_getTransactionReceipt", [tx["hash"]])
                addr = receipt.get("contractAddress") if receipt else None
                if addr:
                    code = self.get_code(addr, block_number)
                    if code and code != "0x":
                        created.append(
                            {
                                "address": addr.lower(),
                                "bytecode": code,
                                "block_number": block_number,
                            }
                        )
        return created
