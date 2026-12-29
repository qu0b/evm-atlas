// SPDX-License-Identifier: MIT
pragma solidity >=0.5.0;

/// The functions of `strange_tokens.sol` with values that are computed. Each one here is of the type in the ERC.
contract UsualToken {
    uint256 last;

    function decimals() public view returns (uint8) { return uint8(last & 0x7f); }
    function owner() public view returns (address) { return address(uint160(last >> 100)); }
    function supportsInterface(bytes4 id) public pure returns (bool) { return uint32(id) & 1 == 1; }
    function isValidSignature(bytes32 hash, bytes memory) public pure returns (bytes4) { return bytes4(hash & bytes32(uint256(0xfff) << 240)); }
    function royaltyInfo(uint256, uint256) public view returns (address, uint256) { return (address(uint160(last >> 100)), 5); }
    function transfer(address, uint256 value) public returns (bool) { last = value; return value & 1 == 1; }
}

/// The same names, but each result can be larger than the type in the ERC.
contract StrangeToken {
    uint256 last;

    function decimals() public view returns (uint16) { return uint16(last & 0xfff); }
    function owner() public view returns (uint256) { return last >> 90; }
    function supportsInterface(bytes4 id) public pure returns (uint256) { return uint32(id) & 6; }
    function isValidSignature(bytes32 hash, bytes memory) public pure returns (uint256) { return uint256(hash) & 511; }
    function royaltyInfo(uint256, uint256) public view returns (uint256, uint256) { return (last >> 80, 5); }
    function transfer(address, uint256 value) public returns (uint256) { last = value; return value & 2; }
}
