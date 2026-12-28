// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.0;

contract Checked {
    uint256 public a;
    uint256 public b;
    mapping(address => uint256) public held;

    function sum() external view returns (uint256) { return a + b; }
    function difference() external view returns (uint256) { return a - b; }
    function product() external view returns (uint256) { return a * b; }
    function quotient() external view returns (uint256) { return a / b; }
    function rest() external view returns (uint256) { return a % b; }
    function next() external view returns (uint256) { return a + 1; }
    function previous() external view returns (uint256) { return a - 1; }
    function twice() external view returns (uint256) { return a * 2; }
    function part(uint256 x) external view returns (uint256) { return x * a / 10000; }
    function share(address who) external view returns (uint256) { return held[who] * a / b; }
    function above(uint256 x) external view returns (uint256) { require(x > a, "low"); return x - a; }
    function isMore(uint256 x) external view returns (bool) { return a + x > b; }
    function several(uint256 x) external view returns (uint256, uint256) { return (a + x, b - x); }
    function wrapping(uint256 x) external view returns (uint256) { unchecked { return a + x * b - 3; } }
    function inverse(uint256 x) external pure returns (uint256) { return ~x; }
    function mixed(uint256 x) external view returns (uint256) { return a ^ x; }
}
