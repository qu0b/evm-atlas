pragma solidity ^0.4.4;

// Only the constructor of `Crowdsale` calls `deploy`. solc before 0.4.22 keeps it in the runtime code.
contract Token {
    event Minted(uint256 amount);
    address owner;

    function mint() { Minted(1); }
    function mintMore() { if (owner == msg.sender) Minted(2); }
}

contract Crowdsale {
    event Bought(uint256 amount);
    Token public token;

    function Crowdsale() { token = deploy(msg.sender); }
    function deploy(address owner) internal returns (Token created) {
        if (owner != 0) created = new Token();
    }
    function buy() payable { Bought(msg.value); }
}
