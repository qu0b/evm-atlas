// SPDX-License-Identifier: MIT
pragma solidity >=0.7.0;

/// A value next to itself without some of its bits. The decoder of solc compares the two as well, but it jumps on the
/// result to reject what does not fit. Here the source uses it.
contract CombinedProbe {
    mapping(uint256 => uint256) marks;
    uint256 total;

    /// Clears the low bits, as registries do that keep a version there.
    function unversioned(uint256 id) external view returns (uint256) { return marks[id ^ uint32(id)]; }
    function versioned(uint256 id, uint32 version) external view returns (uint256) { return marks[id ^ uint32(id) ^ version]; }
    function rounded(uint256 id) external view returns (uint256) { return marks[id - uint32(id)]; }
    function above(uint256 id) external { total = id ^ uint160(id); }
    function rest(bytes32 id) external { total = uint256(id ^ bytes32(bytes4(id))); }
    function fits(uint256 id) external pure returns (bool) { return id == uint32(id); }
    function fitsSigned(int256 a) external pure returns (bool) { return a == int64(a); }

    /// These are as narrow as the decoder says.
    function mark(uint32 id) external view returns (uint256) { return marks[id]; }
    function keep(address who) external { total = uint160(who) ^ 5; }
    function pair(uint64 a, uint32 b) external { total = uint256(a) ^ b; }
    function signed(int64 a) external { total = uint256(int256(a)) ^ 1; }
    function selector(bytes4 id) external { total = uint256(bytes32(id)); }
}
