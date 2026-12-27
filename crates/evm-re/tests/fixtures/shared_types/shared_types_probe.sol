// SPDX-License-Identifier: MIT
// Repo-owned source for the `shared_types` compiler matrix. solc keeps one copy of the code that cleans and returns an
// `address`, so most of these variables are only cleaned there.
pragma solidity >=0.5.0;

contract SharedTypesProbe {
    mapping(uint8 => address) internal byLevel;
    address internal first;
    address internal second;
    address internal third;
    address internal fourth;
    // Counterexample: returned as an address as well, but another function uses all of it.
    uint256 internal packed;

    function level(uint8 x) external view returns (address) { return byLevel[x]; }
    function one() external view returns (address) { return first; }
    function two() external view returns (address) { return second; }
    function three() external view returns (address) { return third; }
    function four() external view returns (address) { return fourth; }
    function same(address x) external pure returns (address) { return x; }
    function me() external view returns (address) { return msg.sender; }
    function target() external view returns (address) { return address(uint160(packed)); }
    function isLarge() external view returns (bool) { return packed > 1000; }
}
