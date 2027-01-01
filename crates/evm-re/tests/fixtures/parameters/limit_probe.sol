// SPDX-License-Identifier: MIT
pragma solidity >=0.4.22;

/// Numbers that the code compares with the first few numbers. What it does with those tells a length or the least
/// amount from the number of an enum, for which it is the others that make it halt.
contract LimitProbe {
    enum Choice { A, B, C }

    Choice public chosen;
    uint256 public amount;
    uint64 public small;

    /// Each index has to be below `count`.
    function filled(uint256 count) external pure returns (uint256[] memory list) {
        list = new uint256[](count);
        list[1] = 7;
        list[2] = 8;
    }

    function atLeast(uint256 value) external {
        require(value > 1);
        amount = value;
    }

    function above(uint256 value, address who) external {
        require(value >= 3 && who != msg.sender);
        amount = value;
    }

    /// Compared like the offset to data that nobody reads.
    function narrow(uint256 value) external {
        require(value < 2 ** 64);
        small = uint64(value);
    }

    function choose(Choice choice) external {
        chosen = choice;
    }

    function chooseFor(Choice choice, address who) external {
        require(who != msg.sender);
        chosen = choice;
    }
}
