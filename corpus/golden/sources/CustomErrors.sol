// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;

interface ILedger {
    function record(address who, uint256 amount) external;
}

/// The common ways solc encodes a custom error, next to code that stores a selector without reverting.
/// Trailing zero bits matter because solc shifts them out: Paused() is 0x9e87fac8 (3 of them),
/// NotOwner(address) is 0x245aecd3 (none).
contract CustomErrors {
    error Paused();
    error Expired();
    error NotOwner(address caller);
    error InsufficientBalance(address account, uint256 available, uint256 required);
    error BadLabel(string label);
    error BadBatch(uint256[] ids, bytes data);
    error LowLevel();

    event Moved(address indexed from, address indexed to, uint256 amount);

    address public owner;
    bool public paused;
    uint256 public deadline;
    ILedger public ledger;
    mapping(address => uint256) public balanceOf;

    constructor() {
        owner = msg.sender;
    }

    function setPaused(bool value) external {
        if (msg.sender != owner) revert NotOwner(msg.sender);
        paused = value;
    }

    function setLedger(ILedger next, uint256 until) external {
        if (msg.sender != owner) revert NotOwner(msg.sender);
        ledger = next;
        deadline = until;
    }

    function move(address to, uint256 amount) external {
        if (paused) revert Paused();
        if (block.timestamp > deadline) revert Expired();
        uint256 available = balanceOf[msg.sender];
        if (available < amount) revert InsufficientBalance(msg.sender, available, amount);
        balanceOf[msg.sender] = available - amount;
        balanceOf[to] += amount;
        emit Moved(msg.sender, to, amount);
        // Same selector-in-memory shape as an error, but it feeds a CALL.
        ledger.record(to, amount);
    }

    function label(string calldata value) external view returns (uint256) {
        if (bytes(value).length > 32) revert BadLabel(value);
        return balanceOf[msg.sender];
    }

    function batch(uint256[] calldata ids, bytes calldata data) external {
        if (ids.length == 0) revert BadBatch(ids, data);
        deadline = ids[0];
    }

    function lowLevel(uint256 value) external {
        bytes4 selector = LowLevel.selector;
        if (value == 0) {
            assembly {
                mstore(0, shr(224, selector))
                revert(0x1c, 4)
            }
        }
        deadline = value;
    }

    function relay(address target, bytes calldata data) external {
        require(msg.sender == owner, "not owner");
        (bool ok, bytes memory ret) = target.call(data);
        if (!ok) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
    }
}
