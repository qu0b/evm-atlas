// SPDX-License-Identifier: MIT
pragma solidity >=0.5.17;

/// Functions that write to storage and emit events. Several read what they write, before or after it.
contract Writes {
    address owner;
    uint96 small;
    address pending;
    bool paused;
    uint256 count;
    mapping(address => uint256) balances;
    mapping(address => mapping(address => uint256)) allowed;
    uint256[] list;
    int64 offset;
    bytes4 tag;

    event Moved(address indexed from, address indexed to, uint256 value);
    event OwnerChanged(address indexed previous, address indexed next);
    event Plain(uint256 number, address who, bool flag);
    event Text(string text);

    function setCount(uint256 a) external { count = a; }
    function pause() external { require(msg.sender == owner, "not the owner"); paused = true; }
    function clear() external { delete pending; delete count; }
    function setBoth(address a, bool b) external { pending = a; paused = b; }
    function setNarrow(int64 a, bytes4 b) external { offset = a; tag = b; }
    function changeOwner(address next) external {
        address old = owner;
        owner = next;
        emit OwnerChanged(old, next);
    }
    function move(address to, uint256 value) external returns (bool) {
        require(balances[msg.sender] >= value, "too much");
        balances[msg.sender] -= value;
        balances[to] += value;
        emit Moved(msg.sender, to, value);
        return true;
    }
    function allow(address who, uint256 value) external returns (bool) {
        allowed[msg.sender][who] = value;
        return true;
    }
    function next() external returns (uint256) { uint256 old = count; count = old + 1; return old; }
    function exchange() external { (count, balances[msg.sender]) = (balances[msg.sender], count); }
    function setAt(uint256 i, uint256 a) external { list[i] = a; }
    function pay() external payable { balances[msg.sender] += msg.value; emit Moved(address(0), msg.sender, msg.value); }
    function either(uint256 a) external { if (a > 5) { count = a; } else { emit Plain(a, msg.sender, paused); } }
    function say() external { emit Text("hello"); }
    /// Any two of these slots can be the same one.
    function anywhere(uint256 a, uint256 b) external returns (uint256 found) {
        assembly { sstore(a, 1) sstore(b, 2) found := sload(a) }
    }
    function around(uint256 a) external returns (uint256) { assembly { sstore(a, 7) } return count; }
    function secret(uint256 a) external { assembly { mstore(0, a) log2(0, 32, 0x1234, caller()) log0(0, 0) } }
}
