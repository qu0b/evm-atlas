// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// Lists whose elements Solar checks one by one: when it copies them to memory, or where the source reads them.
contract ElementProbe {
    struct Record {
        uint256 count;
        address owner;
        bool open;
    }
    struct Pair {
        address owner;
        uint256 count;
    }

    function records(Record[] memory list) external pure returns (uint256) {
        return list.length;
    }

    function pairs(Pair[] memory list, uint256 at) external pure returns (uint256) {
        return list[at % 8].count;
    }

    function owners(address[] memory list) external pure returns (uint256) {
        return list.length;
    }

    function flags(bool[] calldata list, uint256 at) external pure returns (bool) {
        return list[at];
    }

    function table(uint8[][] calldata rows, uint256 at) external pure returns (uint256) {
        return uint256(rows[at][at]) + 1;
    }

    /// The source has the same limits, but says why it rejects a value.
    function below(uint256[] calldata list, uint256 at) external pure returns (uint256) {
        require(list[at] <= 255, "too large");
        return list[at] + 1;
    }

    /// No number has this limit as its largest one.
    function small(uint256[] calldata list, uint256 at) external pure returns (uint256) {
        require(list[at] <= 100);
        return list[at] + 1;
    }
}
