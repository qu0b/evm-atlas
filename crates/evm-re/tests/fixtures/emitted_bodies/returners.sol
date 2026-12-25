// SPDX-License-Identifier: MIT
// Functions that do nothing but return something, or always fail.
contract Returners {
    struct Info { address who; uint96 amount; uint256 at; bool isOpen; }
    struct Wide { uint256 a; uint256 b; uint256 c; uint128 d; uint128 e; address f; }

    address public owner;
    bool public paused;
    uint64 public nonce;
    string public name;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(uint256 => Info) public info;
    mapping(address => bool) public isOperator;
    mapping(uint256 => string) public uri;
    mapping(uint256 => Wide) public wide;
    uint256 internal total;

    function set(address a, uint256 n, string memory s) public {
        owner = a; paused = n == 1; nonce = uint64(n); name = s; balanceOf[a] = n; allowance[a][a] = n;
        info[n] = Info(a, uint96(n), n, n == 2); isOperator[a] = n == 3; uri[n] = s; total = n;
        wide[n] = Wide(n, n, n, uint128(n), uint128(n), a);
    }
    function decimals() public pure returns (uint8) { return 18; }
    function large() public pure returns (uint256) { return 2**256 - 1; }
    function truth() public pure returns (bool) { return true; }
    function token() public pure returns (address) { return 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2; }
    function magic() public pure returns (bytes4) { return 0x150b7a02; }
    function label() public pure returns (string memory) { return "a \"quoted\" \\ label that is longer than one word"; }
    function empty() public pure returns (string memory) { return ""; }
    function pair() public view returns (address, uint256) { return (owner, total); }
    function mine() public view returns (uint256) { return balanceOf[msg.sender]; }
    function ownerBalance() public view returns (uint256) { return balanceOf[owner]; }
    function isUnset() public view returns (bool) { return total == 0; }
    function isLive() public view returns (bool) { return !paused; }
    function hasOwner() public view returns (bool) { return owner != address(0); }
    function same(uint256, uint64 x) public pure returns (uint256) { return x; }
    function disabled(address) public pure returns (bool) { revert("disabled"); }
    function never() public pure { revert(); }
}
