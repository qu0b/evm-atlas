// SPDX-License-Identifier: MIT
pragma solidity >=0.8.0 <0.9.0;

// Variables that share their slot with nothing. solc keeps the unused bytes of the slot when it writes
// them, Solar clears them.
contract Alone {
    address owner;
    uint256 total;
    bool paused;
    uint256 count;
    uint8 level;
    uint256 fees;
    uint64 since;
    uint256 widened;
    mapping(address => bool) listed;
    mapping(uint256 => address) holders;
    mapping(address => mapping(address => uint256)) allowances;
    mapping(uint8 => uint64) times;

    function setOwner(address x) public { require(msg.sender == owner); owner = x; }
    function setPaused(bool x) public { paused = x; }
    function setLevel(uint8 x) public { level = x; }
    function setSince(uint64 x) public { require(!paused); since = x; }
    function setWidened(uint64 x) public { widened = x; }
    function add(uint256 x) public { total += x; count++; fees += x / 100; }
    function hasLevel() public view returns (bool) { return level > 0; }
    function state() public view returns (uint64, uint256) { return (since, widened); }
    function list(address x, bool y) public { listed[x] = y; }
    function isListed(address x) public view returns (bool) { return listed[x]; }
    function hold(uint256 i, address x) public { holders[i] = x; }
    function holder(uint256 i) public view returns (address) { return holders[i]; }
    function approve(address to, uint256 x) public { allowances[msg.sender][to] = x; }
    function setTime(uint8 i, uint64 x) public { times[i] = x; }
    function time(uint8 i) public view returns (uint64) { return times[i]; }
}
