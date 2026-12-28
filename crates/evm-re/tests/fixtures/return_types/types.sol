// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity >=0.4.22;

contract Types {
    enum Phase { Idle, Open, Closed }

    bool public flag;
    address public owner;
    uint8 public small;
    uint64 public packed;
    int24 public tick;
    bytes4 public tag;
    Phase public phase;
    uint256 public full;
    int256 public signed;
    bytes32 public hash;
    string public text;
    mapping(address => uint96) public votes;
    address[] internal people;

    // The value is narrow, the declared type is not.
    function widened() public view returns (uint256) { return uint256(packed); }
    function widenedOwner() public view returns (uint256) { return uint256(uint160(owner)); }
    function maskedWord() public view returns (uint256) { return full & 0xffff; }

    function comparison(uint256 x) public view returns (bool) { return x > full; }
    function sender() public view returns (address) { return msg.sender; }
    function narrowed(uint256 x) public pure returns (uint32) { return uint32(x); }
    function unchecked_(uint256) public pure returns (bool ok) { assembly { ok := calldataload(4) } }

    function constantFlag() public pure returns (bool) { return true; }
    function decimals() public pure returns (uint8) { return 18; }
    function constantWord() public pure returns (uint256) { return 86400; }
    function constantText() public pure returns (string memory) { return "a constant of more than one word, here"; }
    function letter() public pure returns (string memory) { return "x"; }

    function nothing() public { full = 1; }
    function never() public pure returns (uint256) { revert(); }

    function several() public view returns (uint256, address, bool) { return (full, owner, flag); }
    function triple() public view returns (uint256[3] memory r) { r[1] = full; }
    function blob(uint256 n) public pure returns (bytes memory r) { r = new bytes(n); }
    function numbers(uint256 n) public view returns (uint256[] memory r) {
        r = new uint256[](n);
        for (uint256 i = 0; i < n; i++) r[i] = full + i;
    }
    function members() public view returns (address[] memory) { return people; }
}
