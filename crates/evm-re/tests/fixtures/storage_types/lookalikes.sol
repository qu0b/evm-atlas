// SPDX-License-Identifier: MIT
pragma solidity >=0.4.22 <0.9.0;

// Whole words that are used like something narrower. All values are `uint256` in the code.
contract Lookalikes {
    uint256 flags;
    uint256 number;
    uint256 account;
    uint256 parity;
    uint256 state;
    uint256 sum;
    mapping(uint256 => uint256) bitmap;
    mapping(uint256 => uint256) accounts;
    uint256[] list;
    uint256[3] fixedList;

    function setFlag(uint256 i) public { flags |= uint256(1) << i; }
    function clearFlag(uint256 i) public { flags &= ~(uint256(1) << i); }
    function flag(uint256 i) public view returns (bool) { return (flags >> i) & 1 == 1; }
    function setNumber(uint256 x) public { number = x; }
    function low() public view returns (uint8) { return uint8(number); }
    function middle() public view returns (uint32) { return uint32(number >> 64); }
    function setAccount(address x) public { account = uint256(uint160(x)); }
    function getAccount() public view returns (address) { return address(uint160(account)); }
    function isOdd() public view returns (bool) { return parity & 1 == 1; }
    function halve() public { parity = parity >> 1; }
    function enter() public { require(state == 0); state = 1; }
    function leave() public { state = 0; }
    function count(uint256 x) public { sum += x; }
    function setBit(uint256 i) public { bitmap[i / 256] |= uint256(1) << (i % 256); }
    function setAccounts(uint256 i, address x) public { accounts[i] = uint256(uint160(x)); }
    function push(uint256 x) public { list.push(x); }
    function first() public view returns (uint256) { return list[0] + list[1]; }
    function setFixed(uint256 i, uint256 x) public { fixedList[i] = x; }
}
