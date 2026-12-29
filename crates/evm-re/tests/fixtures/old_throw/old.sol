// `throw` in releases of solc before 0.4.10: a jump to address 2 or 0, where no `JUMPDEST` is.
contract Old {
    uint total;
    mapping(address => uint) balances;
    address owner;

    function take(uint a) { if (a > balances[msg.sender]) throw; balances[msg.sender] -= a; total -= a; }
    function own(address a) { if (msg.sender != owner) throw; owner = a; }
    function fail() { throw; }
    function get(uint a) constant returns (uint) { if (a == 7) throw; if (a == 8) return 1; return total; }
    function plain() constant returns (uint) { return total; }
}
