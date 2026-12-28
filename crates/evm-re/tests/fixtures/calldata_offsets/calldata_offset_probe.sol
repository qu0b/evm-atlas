// SPDX-License-Identifier: MIT
pragma solidity >=0.4.16 <0.9.0;

contract CalldataOffsetProbe {
    uint256 public total;
    address public last;

    function one(uint256 amount) external {
        total = amount;
    }

    function four(address who, uint256 amount, bool twice, uint64 more) external {
        last = who;
        total = twice ? amount / 2 : more;
    }
}
