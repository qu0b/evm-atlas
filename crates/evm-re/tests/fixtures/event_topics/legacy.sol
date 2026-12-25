// SPDX-License-Identifier: MIT
pragma solidity >=0.4.24 <0.8.0;

contract Child {
    event ChildCreated(address creator);
    event ChildCalled(uint256 value);

    uint256 internal total;

    constructor() public {
        emit ChildCreated(msg.sender);
    }

    function ping(uint256 value) external {
        total += value;
        emit ChildCalled(value);
    }
}

/// Deploys a contract that logs events of its own.
contract Factory {
    event Deployed(address indexed child);

    function make() external returns (address child) {
        child = address(new Child());
        emit Deployed(child);
    }
}

/// Logs string literals, which are pushed next to the topic.
contract Literals {
    event Note(string text);
    event Tagged(bytes32 indexed tag, string text);

    function note() external {
        emit Note("exactly thirty-two bytes long!!!");
    }

    function tagged() external {
        emit Tagged("another constant of 32 bytes ...", "a literal in the data of the event");
    }
}

/// Reaches both events only through a function pointer in storage.
contract Pointer {
    event First(uint256 value);
    event Second(uint256 value);

    function() internal hook;

    function useFirst() external {
        hook = first;
    }

    function useSecond() external {
        hook = second;
    }

    function run() external {
        hook();
    }

    function first() internal {
        emit First(block.number);
    }

    function second() internal {
        emit Second(block.number);
    }
}

contract Sibling {
    event SiblingCreated(uint256 index);

    constructor(uint256 index) public {
        emit SiblingCreated(index);
    }
}

/// Deploys in loops, where solc keeps the address of the creation code on the stack.
contract Batch {
    event Finished(uint256 count);

    function make(uint256 count) external {
        for (uint256 i = 0; i < count; i++) {
            new Child();
            new Sibling(i);
        }
        emit Finished(count);
    }
}

/// Runs a function whose address only the constructor knew.
contract Preset {
    event Called(uint256 value);

    function() internal hook;

    constructor() public {
        hook = called;
    }

    function run() external {
        hook();
    }

    function called() internal {
        emit Called(block.number);
    }
}
