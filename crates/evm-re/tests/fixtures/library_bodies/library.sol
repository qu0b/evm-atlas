// SPDX-License-Identifier: MIT
pragma solidity >=0.4.16;

/// The code of a library runs with the value that its caller got. No function of it refuses that value, and none can
/// be declared `payable`. Each of the first five does something with it, the others are the same without it.
library Money {
    function paid() external view returns (uint256) { return msg.value; }
    function isPaid() external view returns (bool) { return msg.value > 0; }
    function needsPay(uint256 a) external view returns (uint256) { require(msg.value >= 100, "pay"); return a; }
    function half(uint256 a) external view returns (uint256) { return a ^ (msg.value / 2); }
    function keep(uint256 at) external { assembly { sstore(at, callvalue()) } }

    function given(uint256 a) external pure returns (uint256) { return a; }
    function isGiven(uint256 a) external pure returns (bool) { return a > 0; }
    function needsMore(uint256 a) external pure returns (uint256) { require(a >= 100, "pay"); return a; }
    function halfOf(uint256 a, uint256 b) external pure returns (uint256) { return a ^ (b / 2); }
    function put(uint256 at, uint256 a) external { assembly { sstore(at, a) } }
}
