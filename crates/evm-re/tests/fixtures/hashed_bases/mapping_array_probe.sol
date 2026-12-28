// SPDX-License-Identifier: MIT
// Repo-owned source for the `hashed_bases` compiler matrix: arrays in place whose elements are mappings,
// and arrays in place inside an ERC-7201 struct (solc >= 0.8.0).
pragma solidity >=0.8.0;

contract MappingArrayProbe {
    /// @custom:storage-location erc7201:evm-atlas.token
    struct Books {
        uint256 count; // 0
        uint256[4] limits; // 1
        mapping(address => uint256)[2] votes; // 5
        uint256[] log; // 7
    }

    // keccak256(abi.encode(uint256(keccak256("evm-atlas.token")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant LOCATION =
        0xa4eaeac49c77630e5827f3bb24bb1f379fa994fa1c639b14dfc7e43d9e84d200;

    uint256 private plain; // 0
    mapping(address => uint256)[4] private books; // 1
    mapping(uint256 => uint256)[3] private flags; // 5
    mapping(address => uint256) private direct; // 8

    function store() private pure returns (Books storage b) {
        assembly {
            b.slot := LOCATION
        }
    }

    function book(uint256 i, uint256 v) external {
        books[i][msg.sender] = v;
        direct[msg.sender] = v;
        plain = v;
    }

    // The key is a small constant, like a slot.
    function flag(uint256 i, bool b) external view returns (uint256) {
        return flags[i][b ? 1 : 0];
    }

    function limit(uint256 i, uint256 v) external {
        store().limits[i] = v;
        store().count = v;
    }

    function vote(uint256 i) external view returns (uint256) {
        return store().votes[i][msg.sender];
    }

    function record(uint256 i, uint256 v) external {
        store().log[i] = v;
    }
}
