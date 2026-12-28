// SPDX-License-Identifier: MIT
pragma solidity >=0.4.22 <0.9.0;

// Variables of every kind whose accesses show the type.
contract Variables {
    struct Position { address holder; uint96 amount; uint256 since; bool open; }

    address owner;
    bool paused;
    uint64 started;
    string title;
    bytes blob;
    uint256 total;
    int24 tick;
    bytes4 tag;
    address[] members;
    mapping(address => uint256) balances;
    mapping(address => mapping(address => uint256)) allowances;
    mapping(address => bool) listed;
    mapping(string => address) names;
    mapping(uint256 => Position) positions;
    Position[] queue;
    uint16[] ports;
    mapping(int24 => mapping(bytes4 => uint8)) levels;
    mapping(bool => address[]) teams;

    event Text(string text);
    event Data(bytes data);

    function setOwner(address x) public { require(msg.sender == owner); owner = x; }
    function setPaused(bool x) public { paused = x; }
    function start(uint64 x) public { require(!paused); started = x; }
    function setTitle(string memory x) public { title = x; }
    function showTitle() public { emit Text(title); }
    function setBlob(bytes memory x) public { blob = x; }
    function showBlob() public { emit Data(blob); }
    function add(uint256 x) public { total += x; }
    function setTick(int24 x) public { tick = x; }
    function above(int24 x) public view returns (bool) { return tick > x; }
    function setTag(bytes4 x) public { tag = x; }
    function join() public { members.push(msg.sender); }
    function member(uint256 i) public view returns (address) { return members[i]; }
    function move(address to, uint256 x) public { balances[msg.sender] -= x; balances[to] += x; }
    function approve(address to, uint256 x) public { allowances[msg.sender][to] = x; }
    function list(address x, bool y) public { listed[x] = y; }
    function isListed(address x) public view returns (bool) { return listed[x]; }
    function name(string memory x, address y) public { names[x] = y; }
    function open(uint256 i, uint96 x) public {
        Position storage p = positions[i];
        p.holder = msg.sender; p.amount = x; p.since = block.timestamp; p.open = true;
    }
    function isOpen(uint256 i) public view returns (bool) { return positions[i].open; }
    function change(uint256 i, address x, uint96 y, uint256 z, bool w) public {
        Position storage p = queue[i];
        p.holder = x; p.amount = y; p.since = z; p.open = w;
    }
    function port(uint256 i, uint16 x) public { ports[i] = x; }
    function level(int24 x, bytes4 y) public view returns (uint8) { return levels[x][y] + 1; }
    function team(bool x, uint256 i, address y) public { teams[x][i] = y; }
}
