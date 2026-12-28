contract Conditions {
    struct Entry { address owner; uint64 since; bool isOpen; uint256 amount; }
    address owner;
    bool paused;
    uint64 nonce;
    uint256 total;
    uint256 cap;
    mapping(address => uint256) balance;
    mapping(uint256 => address) ownerById;
    mapping(uint256 => Entry) entry;
    mapping(address => bool) isListed;
    int256 delta;
    bytes32 root;
    uint8 phase;
    bool sealed_;

    function set(address a, uint256 n, bytes32 r, int256 d, bool b) public {
        owner = a; paused = b; nonce = uint64(n); total = n; cap = n + 1; balance[a] = n; ownerById[n] = a;
        entry[n] = Entry(a, uint64(n), b, n); isListed[a] = b; delta = d; root = r; phase = uint8(n); sealed_ = !b;
    }

    function supportsInterface(bytes4 id) public view returns (bool) { return id == 0x01ffc9a7 || id == 0x80ac58cd || id == 0x5b5e139f; }
    function ownerOf(uint256 id) public view returns (address) { require(ownerById[id] != address(0), "no such token"); return ownerById[id]; }
    function balanceOf(address a) public view returns (uint256) { require(a != address(0)); return balance[a]; }
    function either() public view returns (uint256) { return paused ? total : 0; }
    function onlyOwner() public view returns (uint256) { require(msg.sender == owner); return total; }
    function atLeastOne(uint256 n) public pure returns (uint256) { return n > 0 ? n : 1; }
    function mustBeOne(uint256 n) public pure returns (uint256) { require(n == 1, "price"); return 1; }
    function isOwner(address a) public view returns (bool) { return a == owner; }
    function isOther(address a) public view returns (bool) { return a != owner; }
    function smaller() public view returns (uint256) { return total < cap ? total : cap; }
    function atMost(uint256 n) public view returns (bool) { return n <= cap; }
    function above(uint64 n) public view returns (bool) { return n > nonce; }
    function isNegative() public view returns (bool) { return delta < 0; }
    function isBelow(int256 n) public view returns (bool) { return n < delta; }
    function isRoot(bytes32 r) public view returns (bool) { return r == root; }
    function hasStarted() public view returns (bool) { return block.timestamp >= total && !paused; }
    function isAllowed(address a) public view returns (bool) { return isListed[a] || a == owner || balance[a] > 100; }
    function isUsable(address a) public view returns (bool) { return (isListed[a] || a == owner) && !paused; }
    function sameFlag(bool b) public view returns (bool) { return b == paused; }
    function twoFlags() public view returns (bool) { return paused == sealed_; }
    function isTrue(bool b) public view returns (bool) { return b == true && paused == true; }
    function phaseIs(uint8 n) public view returns (bool) { return phase == n; }
    function phaseName() public view returns (uint256) { if (phase == 0) return 10; if (phase == 1) return 20; if (phase < 5) return 30; revert("ended"); }
    function state(uint256 id) public view returns (address, uint256, bool) { if (!entry[id].isOpen) return (address(0), 0, false); return (entry[id].owner, entry[id].amount, true); }
    function details(uint256 id) public view returns (address, uint256, uint256, uint256, uint256, bool) {
        if (entry[id].owner == address(0)) return (owner, 0, 1, 2, 3, false);
        return (entry[id].owner, entry[id].since, entry[id].amount, 4, 5, true);
    }
    function asked(bool b) public pure returns (uint256) { return b ? 7 : 8; }
    function same(uint256 n) public pure returns (uint256) { if (n > 5) { return 3; } return 3; }
}
