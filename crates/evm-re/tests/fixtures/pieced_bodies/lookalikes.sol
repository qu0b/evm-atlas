// SPDX-License-Identifier: MIT
pragma solidity >=0.5.0;

/// Functions that look like those in pieces.sol and need something that no body says.
contract Lookalikes {
    uint256 number;

    // What is hashed depends on how long the argument is, or on what it is.
    function ofBytes(bytes calldata data) external pure returns (bytes32) { return keccak256(data); }
    function ofSome(uint256 len) external pure returns (bytes32 result) { assembly { mstore(0, len) result := keccak256(0, and(len, 63)) } }
    // One of the hashed words is not known.
    function ofGas(uint256 a, uint256 b) external view returns (bytes32) { return keccak256(abi.encode(a, b, gasleft())); }
    // The sign is at a place that the argument names.
    function signAt(uint256 a, uint256 word) external pure returns (uint256 result) { assembly { result := signextend(a, word) } }
    // The division has a sign.
    function signedRatio(uint256 a, uint256 b) external pure returns (uint256 result) { assembly { result := sdiv(a, b) } }
    // More words than anybody could read.
    function long(uint256 a) external pure returns (bytes32) {
        uint256[20] memory words;
        for (uint256 i = 0; i < 20; i++) words[i] = a;
        return keccak256(abi.encode(words));
    }
    // The same as one in pieces.sol, without a difference.
    function ofWords(uint256 a, uint256 b) external view returns (bytes32) { return keccak256(abi.encode(a, b, number)); }
}
