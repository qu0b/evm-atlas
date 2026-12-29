// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;

/// Each function returns what the ERC wants, and each constant is a small one of its type.
contract UsualToken {
    uint256 last;

    function decimals() external pure returns (uint8) { return 18; }
    function owner() external pure returns (address) { return address(0x1234); }
    function supportsInterface(bytes4) external pure returns (bool) { return true; }
    function isValidSignature(bytes32, bytes memory) external pure returns (bytes4) { return 0x1626ba7e; }
    function royaltyInfo(uint256, uint256) external pure returns (address, uint256) { return (address(0x1234), 5); }
    function transfer(address, uint256 value) external returns (bool) { last = value; return true; }

    // This is ERC-20, but nobody can see it.
    function approve(address, uint256) external pure returns (bool) { revert("no"); }
}

/// The same names, but no constant is one of the type in the ERC.
contract StrangeToken {
    uint256 last;

    function decimals() external pure returns (uint16) { return 1000; }
    function owner() external pure returns (uint256) { return 2 ** 200; }
    function supportsInterface(bytes4) external pure returns (uint256) { return 7; }
    function isValidSignature(bytes32, bytes memory) external pure returns (uint256) { return 1; }
    function royaltyInfo(uint256, uint256) external pure returns (uint256, uint256) { return (2 ** 170, 5); }
    function transfer(address, uint256 value) external returns (uint256) { last = value; return 2; }
    function name() external pure returns (string[] memory names) { names = new string[](2); names[1] = "two"; }

    // This is ERC-721, where it returns nothing.
    function approve(address, uint256) external pure { revert("no"); }
}
