// SPDX-License-Identifier: MIT
pragma solidity >=0.8.4;
/// Twins for the first repair: a word that is an immutable must still decide nothing, and an interface id is no listed selector.
contract Twins {
    bytes32 internal immutable KIND; address internal ext; uint256 internal n;
    constructor(bytes32 kind) { KIND = kind; }
    // another deployment has another KIND and answers two words: one type for both would be wrong
    function byKind() external view { bytes32 k = KIND; assembly { if eq(k, 0x4b494e4400000000000000000000000000000000000000000000000000000000) { mstore(0, 1) return(0, 32) } mstore(0, 1) mstore(32, 2) return(0, 64) } }
    function supportsInterface(bytes4 id) external pure returns (bool) { return id == 0x01ffc9a7 || id == 0x80ac58cd || id == 0x5b5e139f; }
    fallback(bytes calldata data) external payable returns (bytes memory) {
        bytes4 s = msg.sig;
        if (s == 0x11223344) { (bool ok, bytes memory r) = ext.delegatecall(data); require(ok); return r; }
        if (s == 0x22334455) return abi.encode(n, n + 1);
        if (s == 0x33445566) { n = 5; return ""; }
        if (s == 0x44556677) return abi.encode("a text that is longer than one word, so it has a size of its own");
        revert();
    }
}
