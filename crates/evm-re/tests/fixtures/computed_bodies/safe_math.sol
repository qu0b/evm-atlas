// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity >=0.4.22 <0.8.0;

contract SafeMath {
    uint256 public a;
    uint256 public b;

    function add_(uint256 x, uint256 y) internal pure returns (uint256 z) { z = x + y; require(z >= x, "add"); }
    function sub_(uint256 x, uint256 y) internal pure returns (uint256) { require(y <= x, "sub"); return x - y; }
    function mul_(uint256 x, uint256 y) internal pure returns (uint256 z) {
        if (x == 0) { return 0; }
        z = x * y;
        require(z / x == y, "mul");
    }
    function div_(uint256 x, uint256 y) internal pure returns (uint256) { require(y > 0, "div"); return x / y; }

    function sum() external view returns (uint256) { return add_(a, b); }
    function difference() external view returns (uint256) { return sub_(a, b); }
    function product() external view returns (uint256) { return mul_(a, b); }
    function quotient() external view returns (uint256) { return div_(a, b); }
    function wraps(uint256 x) external view returns (uint256) { return a + x; }
}
