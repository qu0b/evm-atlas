// SPDX-License-Identifier: MIT
pragma solidity >=0.4.16;
/// A text and a list behind it. The text has a length that the code knows, or one that it reads.
contract TextAndList {
    bytes stored;
    function two(int256 v, uint8 n) public pure returns (bytes memory, int256[] memory) { bytes memory m = abi.encodePacked(uint256(4)); int256[] memory l = new int256[](n); for (uint256 i = 0; i < l.length; i++) { l[i] = v; } return (m, l); }
    function three(address a, uint8 n) public pure returns (bytes memory, address, uint256[] memory) { bytes memory m = abi.encodePacked(uint256(4), a); uint256[] memory l = new uint256[](n); for (uint256 i = 0; i < l.length; i++) { l[i] = i; } return (m, a, l); }
    function read(uint8 n) public view returns (bytes memory, uint256[] memory) { uint256[] memory l = new uint256[](n); return (stored, l); }
    function listFirst(uint8 n) public pure returns (uint256[] memory, bytes memory) { bytes memory m = abi.encodePacked(uint256(4)); uint256[] memory l = new uint256[](n); return (l, m); }
    function without(address a) public pure returns (bytes memory, address) { return (abi.encodePacked(uint256(4), a), a); }
    /// Numbers that are as large as the offset of something behind the text would be. Nothing is there.
    function number(address a) public pure returns (bytes memory, uint256) { a; return (abi.encodePacked(uint256(4)), 128); }
    function numbers(address a) public pure returns (bytes memory, address, uint256) { return (abi.encodePacked(uint256(4), a), a, 192); }
    function constants(uint256 v) public pure returns (uint256[] memory, uint256[] memory) { uint256[] memory l = new uint256[](3); uint256[] memory k = new uint256[](2); k[1] = v; return (k, l); }
    function lists(uint8 n) public pure returns (uint256[] memory, uint256[] memory) { uint256[] memory l = new uint256[](n); uint256[] memory k = new uint256[](3); k[1] = 7; return (k, l); }
    function twoTexts(uint8 n) public view returns (bytes memory, bytes memory) { return (abi.encodePacked(uint256(4)), new bytes(n)); }
}
