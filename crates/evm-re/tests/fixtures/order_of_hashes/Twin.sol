// SPDX-License-Identifier: MIT
pragma solidity >=0.4.26;

/// Slots: pad 0 to 4, m 5, n 6. `m[x][20]` hashes the same words as `d[keccak256(_abi_encode(x, 5))]` in Vyper,
/// where `d` is at slot 20.
contract Twin {
    uint256[5] pad;
    mapping(uint256 => mapping(uint256 => uint256)) m;
    mapping(address => uint256) n;

    function setM(uint256 x, uint256 v) external { m[x][20] = v; }
    function addM(uint256 x, uint256 v) external { m[x][20] += v; }
    function setN(uint256 v) external { n[msg.sender] = v; }
}
