// SPDX-License-Identifier: MIT
// Repo-owned source for the `parameters` compiler matrix (solc 0.4.11 to 0.8.39).
// Early tokens compare the size of the calldata in the source, against addresses that are too short. The decoder of solc
// before 0.5 never looks at the size, so there this comparison is the first one. It only asks for a least size.
pragma solidity >=0.4.11 <0.9.0;

contract SizeProbe {
    mapping(address => uint256) private held;
    uint256 private total;

    modifier sized(uint256 size) {
        require(msg.data.length >= size + 4);
        _;
    }

    // The source asks for less than the parameters take, for as much, and for more.
    function moves(address from, address to, uint256 amount) public sized(64) returns (bool) {
        held[from] -= amount;
        held[to] += amount;
        return true;
    }

    function pays(address to, uint256 amount) public sized(64) returns (bool) {
        held[to] += amount;
        return true;
    }

    function claims(address to, uint256 amount) public sized(96) returns (bool) {
        held[to] += amount;
        return true;
    }

    function plain(address to, uint256 amount) public returns (bool) {
        held[to] += amount;
        return true;
    }

    // Only the first word is asked for, and the others lie behind an offset or in an array.
    function noted(bytes memory note, uint256 amount, address to) public sized(32) returns (bool) {
        held[to] += amount + note.length;
        return true;
    }

    function pairs(uint256 amount, uint256[2] memory parts) public sized(32) returns (bool) {
        total += amount + parts[0] * parts[1];
        return true;
    }

    // The last parameter is not used, and only the source shows that it is there.
    function ignores(address to, uint256 amount, uint256) public sized(96) returns (bool) {
        held[to] += amount;
        return true;
    }
}
