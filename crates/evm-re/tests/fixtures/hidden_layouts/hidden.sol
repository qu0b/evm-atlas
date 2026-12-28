// SPDX-License-Identifier: MIT
pragma solidity >=0.6.12;

/// Functions that do something else for some calls that the ABI allows but no compiler makes, and twins that do not.
/// Each condition holds for at least one call that the code accepts.
contract Hidden {
    address public owner;
    uint256 public done;

    /// Two arguments share their data, so the call is shorter than its parts together.
    function shorter(bytes calldata, bytes calldata) external returns (uint256) {
        bool found;
        assembly {
            let first := calldataload(add(4, calldataload(4)))
            let second := calldataload(add(4, calldataload(0x24)))
            found := lt(calldatasize(), add(132, add(first, second)))
        }
        if (found) owner = msg.sender;
        return 7;
    }
    function exact(bytes calldata, bytes calldata) external returns (uint256) {
        bool found;
        assembly { found := eq(calldatasize(), add(100, calldataload(add(4, calldataload(4))))) }
        if (found) owner = msg.sender;
        return 7;
    }
    /// The second of three arguments comes last, with one byte behind it.
    function last(bytes calldata, bytes calldata, bytes calldata) external returns (uint256) {
        bool found;
        assembly {
            let at := calldataload(0x24)
            found := eq(sub(calldatasize(), add(add(36, at), calldataload(add(4, at)))), 1)
        }
        if (found) owner = msg.sender;
        return 7;
    }
    /// Differences that are below zero.
    function wrapped(bytes calldata) external returns (uint256) {
        bool found;
        assembly { found := eq(sub(calldataload(4), 64), not(30)) }
        if (found) owner = msg.sender;
        return 7;
    }
    function shortened(bytes calldata) external returns (uint256) {
        bool found;
        assembly { found := eq(sub(calldataload(add(4, calldataload(4))), 40), not(6)) }
        if (found) owner = msg.sender;
        return 7;
    }
    /// The place decides where something is in memory.
    function loadedFrom(bytes calldata) external returns (uint256) {
        bool found;
        assembly { mstore(0x340, 1) found := mload(add(0x300, calldataload(4))) }
        if (found) owner = msg.sender;
        return 7;
    }
    function storedAt(bytes calldata) external returns (uint256) {
        bool found;
        assembly { mstore(add(0x300, calldataload(4)), 1) found := mload(0x340) }
        if (found) owner = msg.sender;
        return 7;
    }
    function storedByte(bytes calldata) external returns (uint256) {
        bool found;
        assembly { mstore8(add(0x31f, calldataload(4)), 1) found := mload(0x340) }
        if (found) owner = msg.sender;
        return 7;
    }
    /// What a loop over the data leaves behind.
    function counted(bytes calldata) external returns (uint256) {
        bool found;
        assembly {
            let at := add(36, calldataload(4))
            let size := calldataload(sub(at, 32))
            let i := 0
            for { } lt(i, size) { i := add(i, 32) } { mstore(add(0x300, i), calldataload(add(at, i))) }
            found := eq(i, 64)
        }
        if (found) owner = msg.sender;
        return 7;
    }
    function written(bytes calldata) external returns (uint256) {
        bool found;
        assembly {
            mstore(0x320, 0)
            let end := add(0x300, calldataload(add(4, calldataload(4))))
            for { let at := 0x300 } lt(at, end) { at := add(at, 32) } { mstore(at, 1) }
            found := mload(0x320)
        }
        if (found) owner = msg.sender;
        return 7;
    }
    function listed(uint256[] calldata a) external returns (uint256) {
        uint256 i;
        while (i < a.length) i++;
        if (i == 77) owner = msg.sender;
        return 7;
    }
    /// The place goes through storage.
    function kept(bytes calldata) external returns (uint256) {
        bool found;
        assembly { sstore(1, calldataload(4)) found := eq(sload(1), 64) }
        if (found) owner = msg.sender;
        return 7;
    }
    /// Behind the head is the data only if it is where compilers put it.
    function fixedPlace(bytes calldata) external returns (uint256) {
        bool found;
        assembly { found := iszero(calldataload(0x24)) }
        if (found) owner = msg.sender;
        return 7;
    }
    function fixedCopy(bytes calldata) external returns (uint256) {
        bool found;
        assembly { calldatacopy(0, 0x24, 32) found := iszero(mload(0)) }
        if (found) owner = msg.sender;
        return 7;
    }
    /// These look like the checks of a decoder, but some calls that it takes do not pass them.
    function largerHead(bytes calldata) external returns (uint256) {
        bool found;
        assembly { found := lt(calldatasize(), 101) }
        if (found) owner = msg.sender;
        return 7;
    }
    function moreRoom(bytes calldata) external returns (uint256) {
        bool found;
        assembly { found := gt(add(calldataload(4), 0x45), calldatasize()) }
        if (found) owner = msg.sender;
        return 7;
    }
    function insideTheHead(bytes calldata) external returns (uint256) {
        bool found;
        assembly { found := iszero(calldataload(4)) }
        if (found) owner = msg.sender;
        return 7;
    }

    function plain(bytes calldata) external returns (uint256) { done = 1; return 7; }
    function plainTwo(bytes calldata, bytes calldata) external returns (uint256) { done = 2; return 7; }
    function plainThree(bytes calldata, bytes calldata, bytes calldata) external returns (uint256) { done = 3; return 7; }
    function plainList(uint256[] calldata) external returns (uint256) { done = 4; return 7; }
    /// A loop that leaves nothing behind.
    function plainLoop(uint256[] calldata a) external returns (uint256) {
        for (uint256 i = 0; i < a.length; i++) {}
        done = 5;
        return 7;
    }
    /// The reason lies behind the data of the argument in memory, and is longer than one word.
    function plainReason(bytes memory) public returns (uint256) {
        require(msg.sender == owner, "only the owner may call this function of the contract");
        done = 6;
        return 7;
    }
    /// Checks that all calls pass.
    function plainChecks(bytes calldata) external returns (uint256) {
        bool found;
        assembly {
            let at := calldataload(4)
            found := or(lt(calldatasize(), 36), gt(add(add(at, 36), calldataload(add(at, 4))), calldatasize()))
        }
        if (found) owner = msg.sender;
        return 7;
    }
}
