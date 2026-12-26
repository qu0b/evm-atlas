// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity >=0.4.22;

/// Constants of which all bits up to some byte are set, as in the mask that cleans a narrower type.
contract Constants {
    uint256 public full;

    function lowByte() public pure returns (uint128) { return 255; }
    function lowBytes() public pure returns (uint64) { return 0xffff; }
    function largest() public pure returns (uint64) { return uint64(-1); }
    function largestAddress() public pure returns (address) { return address(uint160(-1)); }
    function highBytes() public pure returns (bytes8) { return 0xffff000000000000; }
    function ownMask() public pure returns (uint8) { return 255; }
    function wholeWord() public pure returns (uint256) { return 255; }
    function several() public view returns (uint96, uint256, uint32) { return (255, full, 0xffff); }
}
