// SPDX-License-Identifier: MIT
pragma solidity >=0.4.22;
/// Functions whose hashes, events, results, and errors are known from their source.
contract MemoryProbe {
    mapping(uint => uint) single; mapping(uint => mapping(uint => uint)) nested; uint last; string text;
    event Moved(uint indexed id, uint from, uint to);
    function one(uint k, uint v) public { single[k] = v; }
    function two(uint a, uint b, uint v) public { nested[a][b] = v; }
    function pair(uint a, uint b) public pure returns (uint, uint) { return (b, a); }
    function moved(uint id, uint a, uint b) public { emit Moved(id, b, a); }
    function refused(uint a) public pure { require(a == 7, "seven only"); }
    function hashed(uint a, uint b) public { last = uint(keccak256(abi.encode(b, a))); }
    /// The length of the text decides where the event is written.
    function copied(uint a, uint b) public { string memory s = text; emit Moved(bytes(s).length, a, b); }
}
