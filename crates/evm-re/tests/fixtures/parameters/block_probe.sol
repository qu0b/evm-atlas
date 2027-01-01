// SPDX-License-Identifier: MIT
pragma solidity >=0.8.0;

/// An array of constant size in the calldata. The source hashes it as a whole, which solc copies in one piece if no element
/// has unused bits, and also uses one element.
contract BlockProbe {
    uint256 total;
    bytes32 digest;

    /// The source converts the element, as the reports of oracles do with the round in their context.
    function converted(bytes32[3] calldata a, uint256 b) external { total = uint40(uint256(a[1])); digest = keccak256(abi.encodePacked(b, a)); }
    function convertedLater(bytes32[3] calldata a, uint256 b) external { digest = keccak256(abi.encodePacked(b, a)); total = uint40(uint256(a[1])); }
    function convertedEncoded(uint256[3] calldata a, uint256 b) external { digest = keccak256(abi.encode(b, a)); total = uint40(a[1]); }
    /// These elements are as narrow as they say.
    function narrow(uint40[3] calldata a, uint256 b) external { total = a[1]; digest = keccak256(abi.encodePacked(b, a)); }
    function narrowEncoded(uint40[3] calldata a, uint256 b) external { digest = keccak256(abi.encode(b, a)); total = a[1]; }
    function kept(uint40[3] memory a, uint256 b) external { total = a[1]; digest = keccak256(abi.encodePacked(b, a)); }
    function moved(uint40[3] calldata a, uint256 b) external { uint40[3] memory m = a; total = m[1] + b; }
    /// The decoder of the elements in memory has no part in this conversion.
    function keptWide(uint256[3] memory a, uint256 b) external { total = uint40(a[1]); digest = keccak256(abi.encodePacked(b, a)); }
    function movedWide(bytes32[3] calldata a, uint256 b) external { bytes32[3] memory m = a; total = uint40(uint256(m[1])) + b; }
}
