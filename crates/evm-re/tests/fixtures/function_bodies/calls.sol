// SPDX-License-Identifier: MIT
pragma solidity >=0.6.5 <0.9.0;

// Looks like `hashes.sol`, but the target is not a builtin on every path. Also a branch that only an
// immutable decides: the runtimes hold zero for it, so this copy never takes it.
contract Calls {
    uint256 stored;
    bool immutable enabled;

    constructor(bool on) {
        enabled = on;
    }

    function plain(uint256 a) public pure returns (bytes32) {
        return sha256(abi.encode(a));
    }

    function ask(address other, uint256 a) public view returns (bytes memory result) {
        (, result) = other.staticcall(abi.encode(a));
    }

    function either(bool builtin, address other, uint256 a) public view returns (bytes memory result) {
        (, result) = (builtin ? address(2) : other).staticcall(abi.encode(a));
    }

    function pay(uint256 a) public returns (bytes memory result) {
        (, result) = address(2).call{value: 1}(abi.encode(a));
    }

    function maybeStore(uint256 a) public {
        if (enabled) stored = a;
    }

    function maybeLoad() public view returns (uint256) {
        return enabled ? stored : 0;
    }
}
