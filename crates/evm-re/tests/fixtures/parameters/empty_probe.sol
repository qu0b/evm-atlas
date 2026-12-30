// SPDX-License-Identifier: MIT
// Repo-owned source for the `parameters` compiler matrix (solc 0.4.26 to 0.8.28). A list in memory that nothing was
// assigned to begins at 0x60, where solc keeps a zero since 0.4.22: it has no elements. What lies behind is the first
// list that the function gets, so whoever reads elements there gives them the types of that one.
// The rows of 0.8.28 without via-IR were compiled with `pragma abicoder v1`, since coder v2 checks each element.
pragma solidity >=0.4.22;

contract EmptyProbe {
    event Sums(uint256[] values);

    mapping(address => uint256) private paid;
    mapping(uint256 => uint256) private marks;

    // The list is created in the first round.
    function sumsOf(address[] memory to, uint256 size) public {
        uint256[] memory sums;
        for (uint256 i = 0; i < to.length; i++) {
            if (sums.length == 0) sums = new uint256[](size);
            for (uint256 j = 0; j < sums.length; j++) sums[j] = add(sums[j], paid[to[i]]);
        }
        emit Sums(sums);
    }

    // The same with a list of numbers.
    function sumsAt(uint256[] memory at, uint256 size) public {
        uint256[] memory sums;
        for (uint256 i = 0; i < at.length; i++) {
            if (sums.length == 0) sums = new uint256[](size);
            for (uint256 j = 0; j < sums.length; j++) sums[j] = add(sums[j], marks[at[i]]);
        }
        emit Sums(sums);
    }

    // Only one of two ways creates it.
    function maybe(address[] memory to, uint256 size) public {
        uint256[] memory sums;
        if (size > 5) sums = new uint256[](size);
        for (uint256 j = 0; j < sums.length; j++) sums[j] = add(sums[j], j);
        for (uint256 i = 0; i < to.length; i++) paid[to[i]] = sums.length;
        emit Sums(sums);
    }

    function add(uint256 a, uint256 b) private pure returns (uint256 c) {
        c = a + b;
        require(c >= a, "too large");
    }
}
