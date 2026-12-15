"""Unit tests for canonical ABI signature hashing and mutability normalization."""

from evm_atlas.eval_loop import abi_signature, keccak256_hex, normalize_abi_mutability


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
