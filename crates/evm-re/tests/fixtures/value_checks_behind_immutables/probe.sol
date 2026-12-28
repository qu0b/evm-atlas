// SPDX-License-Identifier: MIT
pragma solidity >=0.7.0;

/// Payable functions that refuse ether in some deployments only.
contract ValueChecksBehindImmutables {
    address internal immutable token;
    bool internal immutable closed;
    uint256 internal immutable cap;
    uint256 internal total;

    constructor(address token_, bool closed_, uint256 cap_) {
        token = token_;
        closed = closed_;
        cap = cap_;
    }

    function deposit(uint256 amount) external payable {
        if (token != address(0x1234)) require(msg.value == 0, "no ether");
        total += amount;
    }

    function flagged() external payable {
        if (closed) require(msg.value == 0);
        total = 1;
    }

    function capped() external payable {
        if (cap > 5) require(msg.value == 0);
        total = 2;
    }

    /// Refuses ether in every deployment, whatever it says.
    function never() external payable {
        require(msg.value == 0);
        if (closed) total = 3;
    }

    function plain() external {
        if (closed) total = 4;
    }
}
