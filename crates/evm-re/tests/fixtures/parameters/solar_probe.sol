// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// Solar checks all parameters and the size of the calldata in one condition, and small types by their largest value.
contract SolarProbe {
    enum Kind {
        Call,
        DelegateCall
    }
    enum Phase {
        Open,
        Closed,
        Settled
    }

    mapping(address => uint256) private balances;
    mapping(bytes32 => bool) private seen;
    uint256 private total;

    function credit(address to, uint64 amount) external {
        balances[to] = amount;
    }

    function mark(bytes32 id, bool value) external {
        seen[id] = value;
    }

    function small(uint8 n, uint16 m, bytes4 id) external {
        total = uint256(n) + m + uint32(id);
    }

    function signed(int8 n, bool up) external {
        if (up) total = uint256(int256(n));
    }

    function act(Kind kind, uint256 amount) external {
        if (kind == Kind.DelegateCall) revert();
        total = amount;
    }

    function enter(Phase phase, address who) external {
        if (phase == Phase.Closed) balances[who] = 1;
    }

    /// The limits of these numbers are in the source.
    function low(uint256 n) external {
        require(n <= 255);
        total = n;
    }

    function either(uint256 n, uint256 m) external {
        require(n <= 1 && m <= 255);
        total = n + m;
    }
}
