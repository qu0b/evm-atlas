// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity >=0.8.4;

/// Its own code is appended to the contract below, which writes other slots.
contract Child {
    uint256 public first = 7;

    function set(uint256 value) external {
        first = value;
    }
}

/// The compiler writes 0 for both immutables, so in this copy neither branch on them is taken.
contract Flags {
    uint256[5] private gap;
    uint256 private total;
    uint256 private limited;
    bool private immutable open;
    uint256 private immutable limit;

    constructor(bool isOpen, uint256 max) {
        open = isOpen;
        limit = max;
    }

    function add(uint256 value) external returns (address) {
        bool isOpen = open;
        uint256 max = limit;
        require(value != 5);
        if (isOpen) total = value;
        if (max != 0) limited = value;
        return address(new Child());
    }
}
