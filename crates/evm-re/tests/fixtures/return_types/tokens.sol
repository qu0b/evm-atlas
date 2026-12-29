// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;

/// What ERC-20 asks for. Nothing in the code shows the types of the constants.
contract Token {
    address public owner = msg.sender;
    mapping(address => uint256) public balanceOf;
    event Transfer(address indexed from, address indexed to, uint256 value);

    function decimals() external pure returns (uint8) { return 18; }

    function transfer(address to, uint256 value) external returns (bool) {
        balanceOf[msg.sender] -= value;
        balanceOf[to] += value;
        emit Transfer(msg.sender, to, value);
        return true;
    }

    // Not in any standard.
    function precision() external pure returns (uint8) { return 6; }
    function burn(uint256 value) external returns (bool) {
        balanceOf[msg.sender] -= value;
        return true;
    }
}

/// Older than the final text of the standard: nothing is returned, and the decimals are a whole word.
contract OldToken {
    address public owner = msg.sender;
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    function decimals() external pure returns (uint256) { return 18; }

    function transfer(address to, uint256 value) external {
        balanceOf[msg.sender] -= value;
        balanceOf[to] += value;
    }

    function version() external pure returns (uint256) { return 1; }
}
