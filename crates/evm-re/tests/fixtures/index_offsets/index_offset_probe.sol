// SPDX-License-Identifier: MIT
pragma solidity >=0.4.26;

// Elements whose index is computed from an argument of a narrow type, so that its lowest value is known
// and is not zero.

// Optimized via-IR code adds the literals of index and slot up, `(at + 1) + 3` to `at + 4`, and checks
// `at + 1`. Then the address alone no longer shows the slot, so this contract has no such row.
contract IndexOffsetProbe {
    uint256[3] internal gap; // 0x0
    uint256[10] internal numbers; // 0x3
    uint256[4] internal few; // 0xd

    function next(uint8 at) external view returns (uint256) {
        return numbers[uint256(at) + 1];
    }

    function store(uint8 at, uint256 value) external {
        few[uint256(at & 1) + 2] = value;
    }
}

contract ComputedIndexProbe {
    struct Point {
        uint256 x;
        uint256 y;
    }

    uint256[3] internal gap; // 0x0
    uint256[10] internal powers; // 0x3
    uint256[10] internal halves; // 0xd
    uint256[10] internal parts; // 0x17
    Point[6] internal points; // 0x21

    function power(uint8 at) external view returns (uint256) {
        return powers[uint256(1) << (at & 3)];
    }

    function half(uint8 at) external view returns (uint256) {
        return halves[uint256(9) >> (at & 1)];
    }

    function part(uint8 at) external view returns (uint256) {
        return parts[uint256(9) / (uint256(at & 3) + 1)];
    }

    function height(uint8 at) external view returns (uint256) {
        return points[uint256(at) + 2].y; // 0x22, the second member
    }
}
