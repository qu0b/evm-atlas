// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity >=0.8.4;

/// Everything here happens in the deployed contract, never in the one that deploys it.
contract Child {
    address payable owner;
    mapping(address => uint256) paid;

    event Paid(address who);
    error OnlyOwner(address who);

    constructor() {
        owner = payable(msg.sender);
    }

    function pay() external payable {
        paid[msg.sender] += msg.value;
        emit Paid(msg.sender);
    }

    function run(address code) external returns (bool ok) {
        (ok, ) = code.delegatecall("");
    }

    function close() external {
        if (msg.sender != owner) revert OnlyOwner(msg.sender);
        selfdestruct(owner);
    }
}

contract Factory {
    function() internal returns (bool) hook;

    constructor() {
        hook = later;
    }

    /// The runtime code of the legacy code generator does not mention this function. Only the pointer
    /// that the constructor stores leads here.
    function later() internal returns (bool ok) {
        (ok, ) = msg.sender.staticcall("");
    }

    function ask() external returns (bool) {
        return hook();
    }

    function make() external returns (address) {
        return address(new Child());
    }

    /// `[` is a `JUMPDEST`, and `T` and `U` are `SLOAD` and `SSTORE`.
    function text() external pure returns (string memory) {
        return "[TU] [TU] [TU] [TU] [TU] [TU] [TU] [TU] [TU] [TU] [TU] [TU] [TU] [TU] [TU]";
    }
}

/// Like `Factory`, but without a pointer.
contract Maker {
    function ask() external returns (bool ok) {
        (ok, ) = msg.sender.staticcall("");
    }

    function make() external returns (address) {
        return address(new Child());
    }

    /// `[` is a `JUMPDEST`, and `T` and `U` are `SLOAD` and `SSTORE`.
    function text() external pure returns (string memory) {
        return "[TU] [TU] [TU] [TU] [TU] [TU] [TU] [TU] [TU] [TU] [TU] [TU] [TU] [TU] [TU]";
    }
}
