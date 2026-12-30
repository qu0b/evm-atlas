// Calls as solc wrote them before it counted on EIP-150, and memory that it copied with the contract at address 4.
contract Other {
    function price(uint) returns (uint);
    function note(address, uint);
}

contract Calls {
    Other other;
    uint last;
    string public name;
    mapping(uint => string) public titles;

    function ask(uint item) returns (uint) { last = other.price(item); return last; }
    function tell(address to, uint amount) { other.note(to, amount); last = amount; }
    function pay(uint amount) returns (bool) { return msg.sender.call.value(amount)(); }
    function limited(uint item) returns (uint) { return other.price.gas(5000)(item); }
}
