// SPDX-License-Identifier: MIT
pragma solidity >=0.4.22 <0.9.0;

// Arrays of fixed size, whose lengths only the checks of their indices show.
contract Arrays {
    struct Point { address owner; uint96 weight; uint256 x; bool set; }
    struct Season { uint256 start; uint256[3] prizes; address winner; }

    uint256[4] first;
    address owner;
    address[5] signers;
    uint64[6] times;
    int24[4] ticks;
    bool[40] flags;
    uint256[3][2] grid;
    Point[3] points;
    mapping(address => uint256[2]) pairs;
    mapping(uint256 => Season) seasons;
    mapping(address => uint256)[2] ledgers;
    uint128[2][] ranges;
    uint256 last;

    function setFirst(uint256 i, uint256 x) public { first[i] = x; }
    function setOwner(address x) public { require(msg.sender == owner); owner = x; }
    function setSigner(uint256 i, address x) public { signers[i] = x; }
    function signer(uint256 i) public view returns (address) { return signers[i]; }
    function thirdSigner() public view returns (address) { return signers[2]; }
    function setTime(uint256 i, uint64 x) public { times[i] = x; }
    function time(uint256 i) public view returns (uint64) { return times[i]; }
    function setTick(uint256 i, int24 x) public { ticks[i] = x; }
    function above(uint256 i, int24 x) public view returns (bool) { return ticks[i] > x; }
    function setFlag(uint256 i, bool x) public { flags[i] = x; }
    function flag(uint256 i) public view returns (bool) { return flags[i]; }
    function setGrid(uint256 i, uint256 j, uint256 x) public { grid[i][j] = x; }
    function setPoint(uint256 i, uint96 y, uint256 z, bool w) public {
        Point storage p = points[i];
        p.owner = msg.sender; p.weight = y; p.x = z; p.set = w;
    }
    function setPair(uint256 i, uint256 x) public { pairs[msg.sender][i] = x; }
    function setSeason(uint256 i, uint256 j, uint256 x) public {
        Season storage s = seasons[i];
        s.start = x; s.prizes[j] = x; s.winner = msg.sender;
    }
    function credit(uint256 i, uint256 x) public { ledgers[i][msg.sender] += x; }
    function setRange(uint256 i, uint256 j, uint128 x) public { ranges[i][j] = x; }
    function setLast(uint256 x) public { last = x; }
}
