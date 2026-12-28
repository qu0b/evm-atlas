// SPDX-License-Identifier: MIT
pragma solidity >=0.8.20;

/// Enough functions for a search in halves, and a fallback that never succeeds.
contract SettledBits {
    uint256 internal a;
    mapping(address => uint256) internal b;

    function first() external view returns (uint256) { return a; }
    function second(uint256 x) external { a = x; }
    function third(address who) external view returns (uint256) { return b[who]; }
    function fourth(address who, uint256 x) external { b[who] = x; }
    function fifth() external payable { b[msg.sender] += msg.value; }
    function sixth(uint256 x) external pure returns (uint256) { return x * 3; }
    function seventh(uint256 x, uint256 y) external { a = x ^ y; }
    function eighth(bytes32 x) external pure returns (bytes32) { return keccak256(abi.encode(x)); }
    function ninth(bool x) external { if (x) a = 1; }
    function tenth() external view returns (address) { return msg.sender; }
    function eleventh(int256 x) external pure returns (int256) { return -x; }
    function twelfth(address who) external { delete b[who]; }
    fallback() external { revert("no such function"); }
}
