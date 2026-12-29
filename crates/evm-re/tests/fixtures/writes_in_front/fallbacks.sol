// SPDX-License-Identifier: MIT
pragma solidity >=0.6.0;

// A call that matches no function writes, with and without calldata. That says nothing about the functions.
contract Fallbacks {
    uint256 count;
    address last;

    receive() external payable { count = msg.value; }
    fallback() external payable { last = msg.sender; }

    function pure1(uint256 a) external pure returns (uint256) { return a / 2; }
    function view1() external view returns (uint256) { return count / 1; }
    function write1(uint256 a) external { count = a / 1; }
    function pay1() external payable { count = msg.value / 1; }
    function pure2(uint256 a) external pure returns (uint256) { return a / 3; }
    function view2() external view returns (uint256) { return count / 2; }
    function write2(uint256 a) external { count = a / 2; }
    function pay2() external payable { count = msg.value / 2; }
    function pure3(uint256 a) external pure returns (uint256) { return a / 4; }
    function view3() external view returns (uint256) { return count / 3; }
    function write3(uint256 a) external { count = a / 3; }
    function pay3() external payable { count = msg.value / 3; }
    function pure4(uint256 a) external pure returns (uint256) { return a / 5; }
    function view4() external view returns (uint256) { return count / 4; }
    function write4(uint256 a) external { count = a / 4; }
    function pay4() external payable { count = msg.value / 4; }
}

contract Few {
    uint256 count;
    address last;

    receive() external payable { count = msg.value; }
    fallback() external payable { last = msg.sender; }

    function pure1(uint256 a) external pure returns (uint256) { return a / 2; }
    function view1() external view returns (uint256) { return count / 1; }
    function write1(uint256 a) external { count = a / 1; }
    function pay1() external payable { count = msg.value / 1; }
}
