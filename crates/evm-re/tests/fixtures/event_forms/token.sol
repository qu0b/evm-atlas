// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity >=0.4.22;

// One contract cannot declare both forms of `Transfer`, so tokens that are ERC-20 and ERC-721 at once take them
// from two libraries.
library Fungible {
    event Transfer(address indexed from, address indexed to, uint256 amount);

    function transferred(address from, address to, uint256 amount) internal {
        emit Transfer(from, to, amount);
    }
}

library NonFungible {
    event Transfer(address indexed from, address indexed to, uint256 indexed id);

    function transferred(address from, address to, uint256 id) internal {
        emit Transfer(from, to, id);
    }
}

contract Hybrid {
    mapping(address => uint256) internal balances;

    function transfer(address to, uint256 amount) public returns (bool) {
        balances[msg.sender] -= amount;
        balances[to] += amount;
        Fungible.transferred(msg.sender, to, amount);
        if (amount % 10 == 0) NonFungible.transferred(msg.sender, to, amount / 10);
        return true;
    }
}

contract Plain {
    mapping(address => uint256) internal balances;

    function transfer(address to, uint256 amount) public returns (bool) {
        balances[msg.sender] -= amount;
        balances[to] += amount;
        Fungible.transferred(msg.sender, to, amount);
        if (amount % 10 == 0) Fungible.transferred(msg.sender, to, amount / 10);
        return true;
    }
}
