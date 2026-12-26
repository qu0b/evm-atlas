// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity >=0.8.37;

contract Slot {
    event Seen(uint256 slot);

    uint256 public last;

    function current() external view returns (uint256) {
        return block.slotnum;
    }

    function mark() external {
        last = block.slotnum;
    }

    function log() external {
        emit Seen(block.slotnum);
    }

    function twice(uint256 a) external pure returns (uint256) {
        return a * 2;
    }
}
