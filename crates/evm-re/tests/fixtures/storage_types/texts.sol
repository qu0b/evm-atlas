// SPDX-License-Identifier: MIT
pragma solidity >=0.8.0 <0.9.0;

// Texts in storage. Solar takes their length out of the slot in another way than solc.
contract Texts {
    string name;
    bytes data;
    mapping(uint256 => string) names;
    uint256[] list;
    bytes seen;
    string[] lines;

    function getName() public view returns (string memory) { return name; }
    function setName(string calldata x) public { name = x; }
    function hash() public view returns (bytes32) { return keccak256(data); }
    function getOf(uint256 i) public view returns (string memory) { return names[i]; }
    function setOf(uint256 i, string calldata x) public { names[i] = x; }
    function add(uint256 x) public { list.push(x); }
    function at(uint256 i) public view returns (uint256) { return list[i]; }
    function length() public view returns (uint256) { return seen.length; }
    function line(uint256 i) public view returns (string memory) { return lines[i]; }
}
