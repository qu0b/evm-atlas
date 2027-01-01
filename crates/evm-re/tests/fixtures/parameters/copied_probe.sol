// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Assembly that copies a whole struct from the calldata, as contracts do to hash it. Nothing checks its members.
contract CopiedProbe {
    struct Order {
        address owner;
        address token;
        uint256 amount;
        uint32 deadline;
    }

    mapping(bytes32 => bool) used;

    function digest(Order calldata order) private pure returns (bytes32 out) {
        assembly ("memory-safe") {
            let at := mload(0x40)
            mstore(at, 0x1901)
            calldatacopy(add(at, 0x20), order, 0x80)
            out := keccak256(at, 0xa0)
        }
    }

    function copied(Order calldata order) external pure returns (bytes32) {
        return digest(order);
    }

    /// Two members show their types in another place.
    function lookedAt(Order calldata order) external returns (bytes32 id) {
        require(order.owner == msg.sender && order.deadline >= block.timestamp);
        id = digest(order);
        used[id] = true;
    }

    /// All bits of these are used.
    function counted(Order calldata order) external pure returns (bytes32, uint256) {
        return (digest(order), order.amount * 3);
    }

    /// The decoder checks these, as they go to memory one by one.
    function decoded(Order memory order) external pure returns (bytes32) {
        return keccak256(abi.encode(order));
    }

    function values(address owner, address token, uint256 amount, uint32 deadline) external pure returns (bytes32) {
        return keccak256(abi.encode(owner, token, amount, deadline));
    }
}
