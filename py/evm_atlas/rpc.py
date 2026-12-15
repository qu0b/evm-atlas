"""Minimal JSON-RPC client for an Ethereum archive RPC endpoint (defaults to ETH_RPC_URL or http://127.0.0.1:8545)."""

from __future__ import annotations

import os
from typing import Any

import httpx

DEFAULT_RPC_URL = "http://127.0.0.1:8545"

EIP1967_IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
EIP1967_BEACON_SLOT = "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50"
EIP1822_PROXIABLE_SLOT = "0xc5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7"


class ArchiveRpcClient:
    def __init__(self, url: str | None = None, timeout: float = 60.0) -> None:
        self.url = url or os.environ.get("ETH_RPC_URL") or DEFAULT_RPC_URL
        self._client = httpx.Client(timeout=timeout)
        self._req_id = 0

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> ArchiveRpcClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def call(self, method: str, params: list[Any]) -> Any:
        self._req_id += 1
        payload = {"jsonrpc": "2.0", "id": self._req_id, "method": method, "params": params}
        resp = self._client.post(self.url, json=payload)
        resp.raise_for_status()
        data = resp.json()
        if "error" in data:
            raise RuntimeError(f"RPC error for {method}: {data['error']}")
        return data["result"]

    def chain_id(self) -> int:
        return int(self.call("eth_chainId", []), 16)

    def block_number(self) -> int:
        return int(self.call("eth_blockNumber", []), 16)

    def get_code(self, address: str, block: str | int = "latest") -> str:
        tag = hex(block) if isinstance(block, int) else block
        return self.call("eth_getCode", [address, tag])

    def get_storage_at(self, address: str, slot: str, block: str | int = "latest") -> str:
        tag = hex(block) if isinstance(block, int) else block
        return self.call("eth_getStorageAt", [address, slot, tag])

    def probe_proxy_impl(self, address: str, block: str | int = "latest") -> str | None:
        for slot in (EIP1967_IMPL_SLOT, EIP1822_PROXIABLE_SLOT):
            raw = self.get_storage_at(address, slot, block)
            if isinstance(raw, str) and len(raw) == 66 and not raw.endswith("0" * 40):
                return "0x" + raw[-40:].lower()
        return None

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
