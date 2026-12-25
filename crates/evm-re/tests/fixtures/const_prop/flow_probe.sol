// SPDX-License-Identifier: MIT
// Repo-owned source for the `cfa_const_prop` compiler matrix (solc 0.4.26 through 0.8.x).
pragma solidity >=0.4.22 <0.9.0;

library Checked {
    function plus(uint256 a, uint256 b) internal pure returns (uint256 c) {
        c = a + b;
        require(c >= a);
    }
}

interface Maker {
    function make(uint256 salt) external returns (address);
}

contract FlowProbe {
    using Checked for uint256;

    event Added(uint256 value);
    event Folded(uint256 value);
    event Made(address indexed made);

    uint256 public total;

    // State write and log behind a library call (legacy solc masks the internal jump target).
    function add(uint256 v) external {
        total = total.plus(v).plus(1);
        emit Added(v);
    }

    // State write and log behind a loop whose bound is a compile-time constant.
    function fold(uint256 v) external {
        uint256 acc = v;
        for (uint256 i = 0; i < 9; i++) {
            acc = (acc * 31) ^ i;
        }
        total = acc;
        emit Folded(acc);
    }

    // The CALL writes its result over the memory word that held the call's own selector.
    function make(Maker maker, uint256 salt) external {
        address made = maker.make(salt);
        require(made != address(0));
        emit Made(made);
    }

    // Same helpers and loop shape without effects: these must not inherit any.
    function peek(uint256 v) external view returns (uint256) {
        return total.plus(v);
    }

    function mix(uint256 v) external pure returns (uint256 acc) {
        acc = v.plus(1);
        for (uint256 i = 0; i < 9; i++) {
            acc = (acc * 31) ^ i;
        }
    }
}
