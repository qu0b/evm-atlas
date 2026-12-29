// SPDX-License-Identifier: MIT
pragma solidity >=0.5.0 <0.9.0;

/// solc does not clean what it loads from a list in memory. It cleans a sum of narrower numbers, or the number before it
/// makes it wider.
contract SumProbe {
    enum Kind {
        First,
        Second,
        Third
    }

    uint256 private total;
    uint64 private part;
    mapping(uint256 => uint256) private counts;

    event Counted(uint256 n);

    function sum(uint256[] memory ns) public {
        for (uint256 i = 0; i < ns.length; i++) total += ns[i];
    }

    function sumOfParts(uint64[] memory ns) public {
        for (uint256 i = 0; i < ns.length; i++) total += ns[i];
    }

    function sumInPart(uint64[] memory ns) public {
        for (uint256 i = 0; i < ns.length; i++) part += ns[i];
    }

    function least(uint256[] memory ns) public view {
        require(ns[0] + total > 1000);
    }

    function leastPart(uint64[] memory ns) public view {
        require(ns[0] + part > 1000);
    }

    function twice(uint256[] memory ns) public pure returns (uint256) {
        return ns[0] * 2;
    }

    function twiceOfPart(uint64[] memory ns) public pure returns (uint64) {
        return ns[0] * 2;
    }

    function log(uint256[] memory ns, uint256 extra) public {
        emit Counted(ns[0] - extra);
    }

    function count(uint256[] memory ns, uint256 behind) public view returns (uint256) {
        return counts[ns[0] + behind];
    }

    /// A conversion of an enum to a number needs no cleaning.
    function weigh(Kind[] memory kinds) public {
        total += uint256(kinds[0]);
    }
}
