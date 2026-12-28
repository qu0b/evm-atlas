// SPDX-License-Identifier: MIT OR Apache-2.0
// Public mappings for solc 0.1.7 to 0.4.26. The runtimes are in matrix.txt.
contract Sender { mapping(address => uint) public m; function f() public { m[msg.sender] = 1; } }
contract Allowance { mapping(address => mapping(address => uint)) public m; function f(address x, uint v) public { m[msg.sender][x] = v; } }
contract Flags { mapping(address => bool) public m; function f() public { m[msg.sender] = true; } }
contract Numbers { mapping(uint => uint) public m; function f(uint x) public { m[x] = 1; } }
contract Narrow { mapping(uint => uint) public m; uint8 n; function f(uint8 x) public { n = x; m[n] = 1; } }
contract Owners { mapping(uint => address) public m; function f(uint x) public { m[x] = msg.sender; } }
contract Mixed { mapping(uint => mapping(address => uint)) public m; function f(uint x) public { m[x][msg.sender] = 1; } }
contract Converted { mapping(uint => uint) public m; function f() public { m[uint(msg.sender)] = 1; } }
contract OnlyTheGetter { mapping(address => uint) public m; }
