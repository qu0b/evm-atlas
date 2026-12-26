// SPDX-License-Identifier: MIT
pragma solidity >=0.5.0;

/// Loops that copy memory. The first bytes of what the calls pass on are known.
contract CopyProbe {
    // `target.call(abi.encodeWithSelector(..))` copies the encoded call. 4 + 2 * 32 bytes, all of them known.
    function fixedCall(address target, address to, uint256 amount) external returns (bool ok) {
        (ok, ) = target.call(abi.encodeWithSelector(0xa9059cbb, to, amount));
    }

    // Only the selector.
    function shortCall(address target) external returns (bool ok) {
        (ok, ) = target.call(abi.encodeWithSelector(0xd0e30db0));
    }

    // 4 + 5 * 32 bytes.
    function longCall(address target, uint256 a, uint256 b) external returns (bool ok) {
        (ok, ) = target.delegatecall(abi.encodeWithSelector(0x12345678, a, b, a, uint256(7), b));
    }

    // The length is not known, the start is.
    function textCall(address target, string calldata text) external returns (bool ok) {
        (ok, ) = target.call(abi.encodeWithSelector(0x4ed3885e, text));
    }

    // Calldata that is passed on.
    function forward(address target, bytes calldata data) external returns (bool ok) {
        (ok, ) = target.call(data);
    }

    function forwardCopy(address target, bytes memory data) public returns (bool ok) {
        (ok, ) = target.call(data);
    }

    // The hash of two words that were encoded before.
    function hashed(uint256 a, uint256 b) external pure returns (bytes32) {
        bytes memory data = abi.encode(a, b);
        return keccak256(abi.encodePacked(data, a));
    }
}
