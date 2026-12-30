// SPDX-License-Identifier: MIT
pragma solidity >=0.8.0;

/// What Solar returns without a cleanup, because it has checked it before, and lists whose elements take several words.
contract CheckedProbe {
    struct Point {
        uint128 x;
        int64 y;
    }

    function who(address a) external pure returns (address) { return a; }
    function yes(bool a) external pure returns (bool) { return a; }
    function all(uint256 a) external pure returns (uint256) { return a; }
    function number(uint8 a) external pure returns (uint8) { return a; }
    function widened(uint8 a) external pure returns (uint256) { return a; }
    function tag(bytes4 a) external pure returns (bytes4) { return a; }
    function signed(int24 a) external pure returns (int24) { return a; }
    function two(address a, uint8 b) external pure returns (address, uint8) { return (a, b); }
    // The next two are the same code as `who`.
    function converted(address a) external pure returns (uint256) { return uint256(uint160(a)); }
    function limited(uint256 a) external pure returns (uint256) { require(a <= type(uint160).max); return a; }

    function numbers(uint8 n, address a) external pure returns (address, uint96[] memory, bool) {
        return (a, new uint96[](uint256(n) + 1), n > 7);
    }
    function flags(uint256 n, address a) external pure returns (address, bool[] memory) { return (a, new bool[](n)); }
    function plain(uint8 n) external pure returns (uint96[] memory) { return new uint96[](uint256(n) + 1); }

    function pairs(uint8 n) external pure returns (uint96[2][] memory) { return new uint96[2][](uint256(n) + 1); }
    function given(uint96[2][] memory a, address b) external pure returns (address, uint96[2][] memory) { return (b, a); }
    function triples(uint256 n, bool a) external pure returns (bool, bytes4[3][] memory) { return (a, new bytes4[3][](n)); }
    function points(uint256 n, address a) external pure returns (address, Point[] memory) { return (a, new Point[](n)); }
    // Nothing was allocated before, so the result is encoded at a fixed address.
    function pairsAsGiven(uint96[2][] calldata a) external pure returns (uint96[2][] calldata) { return a; }
    function pointsAsGiven(address b, Point[] calldata a) external pure returns (address, Point[] calldata) { return (b, a); }
    function asGiven(uint96[] calldata a) external pure returns (uint96[] calldata) { return a; }
    function wordsAsGiven(uint256[] calldata a) external pure returns (uint256[] calldata) { return a; }
}
