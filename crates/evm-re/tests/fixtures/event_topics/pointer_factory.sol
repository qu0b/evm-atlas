// SPDX-License-Identifier: MIT
pragma solidity >=0.4.24;

contract Deployed {
    event Stored(uint256 value);

    function store(uint256 value) external {
        emit Stored(value);
    }
}

/// Deploys a contract and calls a function through a pointer in storage. Where that call leads is not
/// known, but it never leads into the creation code.
contract PointerFactory {
    event Made(address child);
    event Hooked(uint256 value);

    function(uint256) internal hook;

    function choose(bool plain) external {
        if (plain) {
            hook = once;
        } else {
            hook = twice;
        }
    }

    function run(uint256 value) external {
        hook(value);
    }

    function make() external {
        emit Made(address(new Deployed()));
    }

    function once(uint256 value) internal {
        emit Hooked(value);
    }

    function twice(uint256 value) internal {
        emit Hooked(value * 2);
    }
}
