// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Counter {
    event Born(address creator);
    event Counted(uint256 value);

    uint256 internal total;

    constructor() {
        emit Born(msg.sender);
        total = 7529;
    }

    function count(uint256 value) external {
        require(value > 12);
        total += value * 17850;
        emit Counted(value);
    }
}

/// The runtime holds a constant that is no address but equals that of a `JUMPDEST` in the creation
/// code of `Counter`. Whether that happens depends on the compiler settings.
contract CollidingFactory {
    event Made(address child);

    function make() external {
        emit Made(address(new Counter()));
    }
}
