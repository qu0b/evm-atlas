// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity >=0.5.0;
pragma experimental ABIEncoderV2;

// Functions whose arguments have any size, and which do the same for all sizes.
contract Sized {
    struct Pair { uint256 first; address second; }
    struct Named { uint256 id; bytes data; int24 step; }

    uint256 internal number = 5;
    mapping(address => uint256) internal amounts;

    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) { return 0x150b7a02; }
    function copied(bytes memory) public pure returns (uint256) { return 7; }
    function text(string calldata) external view returns (uint256) { return number; }
    function list(uint256[] calldata) external pure returns (bool) { return true; }
    function people(address[] memory, bytes memory) public pure {}
    function behind(bytes calldata, uint256 x, uint256[] calldata) external pure returns (uint256) { return x; }
    function amountOf(string calldata, address who, bytes calldata) external view returns (uint256) { return amounts[who]; }
    function pair(Pair calldata, uint256 x) external pure returns (uint256) { return x; }
    function fixedList(uint256[3] calldata, address x) external pure returns (address) { return x; }
    function named(Named calldata, uint256 x) external view returns (uint256) { require(x < number); return x; }
    function pairs(Pair[] calldata, uint256 x) external pure returns (uint256) { return x; }
    function refused(bytes calldata) external pure { revert("no"); }
    function failing(bytes calldata) external pure { assembly { mstore(0, shl(224, 0x0a85dc29)) revert(0, 4) } }
    function failingWith(uint256 x, bytes calldata) external view {
        uint256 n = number;
        assembly { mstore(0, shl(224, 0x11223344)) mstore(4, x) mstore(36, n) revert(0, 68) }
    }
    function step(int24 x) external pure returns (int24) { return x; }
    function wide(int24 x) external pure returns (int256) { return x; }
    function isBelow(int128 x, int128 y) external pure returns (bool) { return x < y; }
}
