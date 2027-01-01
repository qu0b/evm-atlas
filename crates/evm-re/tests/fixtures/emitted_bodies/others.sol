// SPDX-License-Identifier: MIT
// Functions that look like those in returners.sol, but do something else in some state or call.
contract Others {
    event Read(uint256 n);
    address owner;
    bool paused;
    uint64 nonce;
    string name;
    mapping(address => uint256) balance;
    mapping(address => mapping(address => uint256)) allowed;
    uint256 total;
    uint256[] list;

    function set(address a, uint256 n, string memory s) public {
        owner = a; paused = n == 1; nonce = uint64(n); name = s; balance[a] = n; allowed[a][a] = n; total = n; list.push(n);
    }
    function counted() public returns (uint256) { total = total + 1; return nonce; }
    function logged() public returns (uint256) { emit Read(1); return 7; }
    function asked(address a) public returns (uint256) { a.call(""); return 7; }
    function sum() public view returns (uint256) { return total + nonce; }
    function low() public view returns (uint256) { return total & 0x7f; }
    function flipped() public view returns (uint256) { return total ^ 1; }
    function either() public view returns (uint256) { return paused ? total : 0; }
    function onlyOwner() public view returns (uint256) { require(msg.sender == owner); return total; }
    function atLeastOne(uint256 n) public pure returns (uint256) { return n > 0 ? n : 1; }
    function element(uint256 i) public view returns (uint256) { return list[i]; }
    function shortName() public view returns (string memory) { return bytes(name).length < 32 ? name : "long"; }
    function longName() public view returns (string memory) { return bytes(name).length > 31 ? name : "short"; }
    function named() public view returns (string memory) { return bytes(name).length == 0 ? "unnamed" : name; }
    function control() public pure returns (string memory) { return "two\nlines"; }
    function mustBePaid(uint256 n) public pure returns (uint256) { require(n == 1, "price"); return 1; }
}
