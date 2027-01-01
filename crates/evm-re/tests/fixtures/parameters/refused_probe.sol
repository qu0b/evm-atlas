// SPDX-License-Identifier: MIT
pragma solidity >=0.7.5;
pragma abicoder v2;

/// Checks of the source that compare a value with a part of it, as the decoder does. The decoder answers nothing.
contract RefusedProbe {
    bytes32 constant HIGH = 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000;
    mapping(uint256 => uint256) seen;
    uint256 last;

    function either(bytes32 seed, bytes32 root) external {
        if ((seed & HIGH) != seed || (root & HIGH) != root) revert("not canonical");
        last = uint256(seed) + uint256(root);
    }

    function both(uint256 id, uint256 other) external {
        require(id == uint32(id) && other == uint64(other), "too large");
        last = id + other;
    }

    function told(uint256 id) external {
        require(id == uint32(id), "too large");
        last = id;
    }

    function asserted(uint256 id) external {
        assert(id == uint32(id));
        last = id;
    }

    function skipped(uint256 id) external {
        if (id != uint256(uint160(id))) {
            last = 1;
        } else {
            seen[id] = 1;
        }
    }

    /// Nothing is refused here, but the code does not show that within the few instructions of a refusal.
    function answered(uint256 id) external returns (uint256) {
        if (id != uint8(id)) return 7;
        last = id;
        return 1;
    }

    /// Without a text, this is what the decoder does with a `uint32`.
    function silent(uint256 id) external {
        require(id == uint32(id));
        last = id;
    }

    /// The decoder has checked these, and the source has a text for something else.
    function decoded(uint32 id, bytes16 seed, address owner) external {
        require(id != 7 && owner != address(0), "not allowed");
        seen[id] = uint256(uint128(seed));
        last = uint256(uint160(owner));
    }

    function list(uint64[] calldata ids, address[] memory owners) external {
        require(ids.length == owners.length, "lengths");
        for (uint256 i = 0; i < ids.length; i++) {
            seen[ids[i]] = uint256(uint160(owners[i]));
        }
    }
}
