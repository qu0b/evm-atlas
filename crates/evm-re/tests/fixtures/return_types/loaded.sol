// SPDX-License-Identifier: MIT
pragma solidity >=0.8.0;
/// Each function loads a list of small elements from storage first. The via-IR pipeline writes 32 stores for each slot
/// of such a list, so there are more words in memory than the walk keeps when the result is encoded.
contract LoadedList {
    uint8[] private small;
    uint256[3] private three;
    address private owner;
    address[2] private pair;
    function ownerAndFlag(uint256 n) external view returns (address, bool) { uint8[] memory m = small; return (owner, m[n] > 3); }
    function owners(uint256 n) external view returns (address[2] memory) { uint8[] memory m = small; require(m[n] > 1); return pair; }
    function listAndThree() external view returns (uint8[] memory, uint256[3] memory) { return (small, three); }
}
