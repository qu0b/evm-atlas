// SPDX-License-Identifier: MIT
pragma solidity >=0.6.12;

interface Token {
    function transfer(address to, uint256 amount) external returns (bool);
    function totalSupply() external view returns (uint256);
}
interface Other {
    function ping() external;
    function pair(uint256 a) external payable returns (uint256, uint256);
}

/// Calls that may change something, in the forms that solc has for them.
contract Calls {
    uint256 count;
    address payable owner;
    uint256 total;
    mapping(address => uint256) balances;
    event Seen(uint256 before, uint256 then);
    event Result(bool ok);

    function pay(address payable a, uint256 v) external { a.transfer(v); }
    function payOwner() external { require(msg.sender == owner, "not the owner"); owner.transfer(address(this).balance); }
    function trySend(address payable a, uint256 v) external { bool ok = a.send(v); emit Result(ok); }
    function raw(address a, uint256 v) external { (bool ok, ) = a.call{value: v}(""); require(ok, "failed"); }
    function rawData(address a, uint256 v) external { (bool ok, ) = a.call(abi.encodeWithSignature("transfer(address,uint256)", owner, v)); emit Result(ok); }
    function give(Token t, address to, uint256 v) external { require(t.transfer(to, v), "no transfer"); count = v; }
    function ping(Other a) external { a.ping(); }
    function pair(Other a, uint256 v) external payable returns (uint256) { (uint256 x, uint256 y) = a.pair{value: msg.value}(v); return x > y ? x : y; }
    /// The other contract may change `count`, so the first value is kept, and the second one is read again.
    function around(Other a) external { uint256 b = count; a.ping(); emit Seen(b, count); }
    function balance(address payable a) external { uint256 b = address(this).balance; a.transfer(1); emit Seen(b, address(this).balance); }
    /// The effect comes last, so the call may come back.
    function withdraw() external { uint256 v = balances[msg.sender]; (bool ok, ) = msg.sender.call{value: v}(""); require(ok); balances[msg.sender] = 0; }
    /// The other contract may read `count`.
    function asksAfter(Token t) external { count = 1; total = t.totalSupply(); }
    function asksTwice(Token t, Other a) external { uint256 b = t.totalSupply(); a.ping(); emit Seen(b, t.totalSupply()); }
}
