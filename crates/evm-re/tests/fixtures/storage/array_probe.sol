// SPDX-License-Identifier: MIT
// Repo-owned source for the `storage` compiler matrix (solc 0.4.26 to 0.8.28).
pragma solidity >=0.4.26;

contract ArrayProbe {
    struct Point {
        uint256 x;
        uint256 y;
    }

    uint256[5] private totals; // 0 to 4
    uint256 private plain; // 5
    Point[3] private points; // 6 to 11
    uint8[40] private flags; // 12 and 13, packed
    address[2] private owners; // 14 and 15, only read
    address[2] private guards; // 16 and 17, only read, by the same helper
    uint256[4] private unusedArray; // 18 to 21
    mapping(uint256 => uint256[3]) private grid; // 22
    uint256[1000] private history; // 23 to 1022, only written
    uint256 private last; // 1023

    function total(uint256 i) external view returns (uint256) {
        return totals[i];
    }

    function add(uint256 i, uint256 value) external {
        totals[i] += value;
        history[i] = value;
    }

    function sum() external view returns (uint256 value) {
        for (uint256 i = 0; i < 5; i++) value += totals[i];
    }

    function move(uint256 i, uint256 x, uint256 y) external {
        points[i].x = x;
        points[i].y = y;
    }

    function point(uint256 i) external view returns (uint256, uint256) {
        return (points[i].x, points[i].y);
    }

    function setFlag(uint256 i, uint8 value) external {
        flags[i] = value;
    }

    function pick(address[2] storage list, uint256 i) private view returns (address) {
        return list[i];
    }

    function party(uint256 i) external view returns (address, address) {
        return (pick(owners, i), pick(guards, i));
    }

    function cell(uint256 key, uint256 i) external view returns (uint256) {
        return grid[key][i];
    }

    // A bounded number that is not used as an index.
    function limited(uint256 amount) external {
        require(amount < 9 && amount < last);
        plain = amount + 77;
    }

    // A storage pointer that the caller supplies.
    function raw(uint256 pointer) external view returns (uint256 value) {
        require(pointer >= 2**200 && pointer < 2**255);
        assembly {
            value := sload(add(pointer, 19))
        }
    }
}
