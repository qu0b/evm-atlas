// SPDX-License-Identifier: MIT
pragma solidity >=0.5.0;
/// Loops next to a text or a list, whose size is the caller's choice. The first text that is tried has 32 bytes.
contract Texts {
    uint256 last; mapping(uint256 => uint256) values; event Seen(uint256 a);
    function beside(string calldata, uint256 n) external returns (uint256 x) { for (uint256 i = 0; i < n; i++) x = x ^ (i * 3); last = x; }
    function besideInMemory(string memory, uint256 n) public returns (uint256 x) { for (uint256 i = 0; i < n; i++) { values[i] = x; x = x ^ (i * 3); } }
    function chance(string calldata s, uint256 n) external returns (uint256 x) { uint256 k = 32; for (uint256 i = 0; i < n; i++) { x = x + k; k = bytes(s).length; } last = x; }
    function chanceInMemory(string calldata s, uint256 n) external pure returns (uint256 x) { uint256 k = bytes(s).length; assembly { mstore(0, 32) for { let i := 0 } lt(i, n) { i := add(i, 1) } { x := add(x, mload(0)) mstore(0, k) } } }
    function flagged(string calldata s, uint256 n) external pure returns (uint256 x) { bool long; for (uint256 i = 0; i < n; i++) { if (long) x = x + 1; long = bytes(s).length > 32; } }
    function bound(string calldata s, uint256 n) external pure returns (uint256 x) { uint256 k = bytes(s).length; for (uint256 i = 0; i < n; i++) { if (i == k) break; x = x + 2; } }
    function boundByList(uint256[] calldata l, uint256 n) external pure returns (uint256 x) { for (uint256 i = 0; i < n; i++) { if (i == l.length) break; x = x + 2; } }
    function first(uint256[] calldata l, uint256 n) external pure returns (uint256 x) { require(l.length > 0); for (uint256 i = 0; i < n; i++) x = x ^ (l[0] + i % 3); }
    function behind(string calldata s, uint256 n) external returns (uint256 x) { for (uint256 i = 0; i < n; i++) x = x + 2; emit Seen(x); if (bytes(s).length > 32) last = x; }
    function hashed(string calldata s, uint256 n) external pure returns (bytes32 x) { for (uint256 i = 0; i < n; i++) x = keccak256(abi.encodePacked(x, bytes(s))); }
    function offset(string calldata s, uint256 n) external pure returns (uint256 x) { uint256 o; assembly { o := calldataload(4) } for (uint256 i = 0; i < n; i++) x = x + o; bytes(s); }
    function size(string calldata s, uint256 n) external pure returns (uint256 x) { uint256 k = 196; for (uint256 i = 0; i < n; i++) { x = x ^ k; k = msg.data.length; } bytes(s); }
}
