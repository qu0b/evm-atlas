// SPDX-License-Identifier: MIT
// Repo-owned source for the `revert_errors` compiler matrix (solc >= 0.4.22).
pragma solidity >=0.4.22;

// Errors from before the `error` keyword: encoded as `bytes` and reverted with by a shared helper.
contract EncodedProbe {
    bytes4 private constant TOO_LOW = bytes4(keccak256("TooLow(uint256,uint256)"));
    bytes4 private constant NESTED = bytes4(keccak256("Nested(address,bytes)"));
    bytes4 private constant PING = bytes4(keccak256("ping(uint256)"));
    bytes4 private constant PONG = bytes4(keccak256("pong(uint256)"));

    uint256 private total;

    function bubble(bytes memory data) internal pure {
        assembly {
            revert(add(data, 32), mload(data))
        }
    }

    function tooLow(uint256 have, uint256 want) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(TOO_LOW, have, want);
    }

    function store(uint256 v) external {
        if (v < 10) bubble(tooLow(v, 10));
        if (v < total) bubble(tooLow(v, total));
        total = v;
    }

    function nested(uint256 v) external view {
        if (v < total) bubble(abi.encodeWithSelector(NESTED, msg.sender, new bytes(v)));
    }

    function named(uint256 v) external view {
        if (v < total) bubble(abi.encodeWithSignature("Named(uint256)", v));
    }

    // The caller chooses the selector.
    function chosen(bytes4 id, uint256 v) external view {
        if (v < total) bubble(abi.encodeWithSelector(id, v));
    }

    // Encoded in the same way, but sent or returned.
    function ping(address target, uint256 v) external {
        target.call(abi.encodeWithSelector(PING, v));
    }

    function pong(uint256 v) external pure returns (bytes memory) {
        return abi.encodeWithSelector(PONG, v);
    }
}
