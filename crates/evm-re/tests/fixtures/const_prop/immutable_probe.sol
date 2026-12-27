// SPDX-License-Identifier: MIT
// Repo-owned source for the `cfa_const_prop` compiler matrix (solc >= 0.8.0).
pragma solidity ^0.8.0;

contract ImmutableProbe {
    uint256 public total;
    uint256 private immutable startsAt;
    function(uint256) internal immutable store;

    constructor(uint256 start) {
        startsAt = start;
        store = write;
    }

    function write(uint256 v) internal {
        total = v;
    }

    // Reads the clock only when the deployment configured a start time.
    function active() external view returns (bool) {
        return startsAt != 0 && block.timestamp > startsAt;
    }

    // Writes state through an immutable internal function pointer.
    function run(uint256 v) external {
        store(v);
    }

    function twice(uint256 v) external pure returns (uint256) {
        return v * 2;
    }
}
