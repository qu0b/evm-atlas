// SPDX-License-Identifier: MIT
pragma solidity >=0.4.22;
/// Conditions with a known number of `&&` and `||`, which short-circuit in different ways.
contract ConditionsProbe {
    uint a; uint b; mapping(address => uint) m; uint out;
    function both(uint x, uint y) public { if (x > 5 && y < 9) { out = 1; } else { out = 2; } }
    function either(uint x, uint y) public { if (x > 5 || y < 9) { out = 1; } else { out = 2; } }
    function chain(uint x, uint y, uint z) public { if (x > 5 && y < 9 && z != 3) { out = 1; } }
    function mixed(uint x, uint y, uint z) public { if ((x > 5 && y < 9) || z == 3) { out = 1; } }
    function nested(uint x, uint y, uint z) public { if (x > 5 && (y < 9 || z == 3)) { out = 1; } }
    function stored(uint x) public { if (a > x && b < x) { out = 1; } }
    function mapped(uint x) public { if (x > 5 && m[msg.sender] > x) { out = 1; } }
    function required(uint x, uint y) public { require(x > 5 && y < 9); out = 1; }
    function returned(uint x, uint y) public view returns (bool) { return x > a && y < b; }
    function apart(uint x, uint y) public { if (x > 5) { out = 1; if (y < 9) { out = 2; } } }
    function loops(uint n) public { for (uint i = 0; i < n && i < 9; i++) { if (i == a || i == b) break; out = i; } }
}
