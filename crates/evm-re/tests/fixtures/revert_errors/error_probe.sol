// SPDX-License-Identifier: MIT
// Repo-owned source for the `revert_errors` compiler matrix (solc >= 0.8.4).
pragma solidity ^0.8.4;

interface ITarget {
    function ping(uint256 v) external returns (uint256);
    function poke(bytes calldata data) external;
}

contract ErrorProbe {
    struct Order {
        address maker;
        uint256[] amounts;
        bytes data;
    }

    error Unauthorized();
    error BelowMinimum(uint256 have, uint256 want);
    error Rejected(address who, string reason, bytes data);
    error BadOrder(Order order, uint8 code);
    error Expired(uint256 at);
    error Failed(bytes inner);
    error Scratch();

    address private owner = msg.sender;
    uint256 private total;

    modifier onlyOwner() {
        if (msg.sender != owner) revert Unauthorized();
        _;
    }

    function checkExpiry(uint256 at) internal view {
        if (block.timestamp > at) revert Expired(at);
    }

    // The same error with different arguments, and a helper shared with `submit`.
    function add(uint256 v, uint256 at) external onlyOwner {
        checkExpiry(at);
        if (v < 10) revert BelowMinimum(v, 10);
        total += v;
        if (total < 100) revert BelowMinimum(total, 100);
    }

    // Dynamic arguments go through shared encoders with copy loops.
    function submit(Order memory order, string memory reason, uint256 at) external onlyOwner {
        checkExpiry(at);
        if (order.maker == address(0)) revert BadOrder(order, 1);
        if (order.amounts.length == 0) revert Rejected(order.maker, reason, order.data);
        require(order.amounts.length < 5, "too many");
        total = order.amounts[0];
    }

    // `ping` and `poke` selectors are call data, and the callee's revert data is unknown.
    function forward(ITarget target, bytes calldata data) external returns (uint256 r) {
        target.poke(data);
        try target.ping(total) returns (uint256 v) {
            r = v;
        } catch (bytes memory inner) {
            if (inner.length == 0) revert Failed(inner);
            assembly {
                revert(add(inner, 32), mload(inner))
            }
        }
    }

    // Right-aligned selector in scratch memory: `mstore(0, sel); revert(28, 4)`.
    function scratch(uint256 v) external pure returns (uint256) {
        bytes4 selector = Scratch.selector;
        if (v == 0) {
            assembly {
                mstore(0, shr(224, selector))
                revert(28, 4)
            }
        }
        return v;
    }

    // Selector-shaped values that are returned or compared, never reverted with.
    function onReceived(bytes4 id) external pure returns (bytes4) {
        return id == 0x01ffc9a7 ? bytes4(0x150b7a02) : bytes4(0xf23a6e61);
    }
}
