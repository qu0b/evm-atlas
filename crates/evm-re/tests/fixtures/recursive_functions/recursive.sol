// SPDX-License-Identifier: MIT
// Repo-owned source for the `recursive_functions` compiler matrix. Each function that only reads has a twin ending in
// `Writes`, which stores something at one depth of the recursion and is the same otherwise.
pragma solidity >=0.4.16;

contract RecursiveProbe {
    uint256 internal total;
    mapping(uint256 => uint256) internal next;

    // One call of itself, in the middle of an expression.
    function sum(uint256 n) public view returns (uint256) {
        if (n == 0) return total;
        return sum(n - 1) + next[n];
    }

    function sumWrites(uint256 n) public returns (uint256) {
        if (n == 0) return total;
        if (n == 3) total = n;
        return sumWrites(n - 1) + next[n];
    }

    // Two calls of itself. The twin writes where the recursion ends.
    function fib(uint256 n) public pure returns (uint256) {
        if (n < 2) return n;
        return fib(n - 1) + fib(n - 2);
    }

    function fibWrites(uint256 n) public returns (uint256) {
        if (n < 2) {
            total = n;
            return n;
        }
        return fibWrites(n - 1) + fibWrites(n - 2);
    }

    // Two functions that call each other. The twin writes in the second one.
    function isEven(uint256 n) public pure returns (bool) {
        return n == 0 ? true : isOdd(n - 1);
    }

    function isOdd(uint256 n) public pure returns (bool) {
        return n == 0 ? false : isEven(n - 1);
    }

    function isEvenWrites(uint256 n) public returns (bool) {
        return n == 0 ? true : isOddWrites(n - 1);
    }

    function isOddWrites(uint256 n) internal returns (bool) {
        if (n == 5) delete total;
        return n == 0 ? false : isEvenWrites(n - 1);
    }

    // The twin writes on the way back.
    function depth(uint256 at) public view returns (uint256) {
        uint256 below = at == 0 ? 0 : depth(next[at]);
        return below + 1;
    }

    function depthWrites(uint256 at) public returns (uint256) {
        uint256 below = at == 0 ? 0 : depthWrites(next[at]);
        if (below == 7) next[at] = below;
        return below + 1;
    }

    // A function pointer goes along. The twin replaces it at one depth.
    function fold(uint256 n) external pure returns (uint256) {
        return apply1(double, n);
    }

    function foldWrites(uint256 n) external returns (uint256) {
        return apply2(harmless, n);
    }

    function apply1(function(uint256) internal pure returns (uint256) f, uint256 n) internal pure returns (uint256) {
        return n == 0 ? 1 : f(apply1(f, n - 1));
    }

    function apply2(function(uint256) internal returns (uint256) f, uint256 n) internal returns (uint256) {
        return n == 0 ? 1 : f(apply2(n == 2 ? store : f, n - 1));
    }

    function double(uint256 x) internal pure returns (uint256) { return x * 2; }
    function harmless(uint256 x) internal returns (uint256) { return x * 2; }
    function store(uint256 x) internal returns (uint256) { total = x; return x; }

    // Loops, several variables, and a list in memory between the calls.
    function sorted(uint256 seed) external pure returns (uint256) {
        uint256[] memory list = new uint256[](8);
        for (uint256 i = 0; i < list.length; i++) list[i] = uint256(keccak256(abi.encodePacked(seed, i)));
        sort(list, 0, list.length - 1);
        return list[0];
    }

    function sort(uint256[] memory list, uint256 low, uint256 high) internal pure {
        uint256 i = low;
        uint256 j = high;
        uint256 pivot = list[(low + high) / 2];
        while (i <= j) {
            while (list[i] < pivot) i++;
            while (list[j] > pivot) j--;
            if (i > j) break;
            (list[i], list[j]) = (list[j], list[i]);
            i++;
            if (j == 0) break;
            j--;
        }
        if (low < j) sort(list, low, j);
        if (i < high) sort(list, i, high);
    }
}
