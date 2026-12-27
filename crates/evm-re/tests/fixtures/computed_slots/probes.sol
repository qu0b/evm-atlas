// SPDX-License-Identifier: MIT
pragma solidity >=0.8.0;

// Arrays at hashed slots. From 2^255 on, Solar writes `slot + index` as `index - (-slot)`, because the
// negated slot has leading zeros.
contract NamespacedArrays {
    struct Numbers {
        uint256 count;
        uint256[4] items;
    }

    bytes32 private constant HIGH = keccak256("numbers.16"); // 0xc193..
    bytes32 private constant LOW = keccak256("numbers.8"); // 0x46f8..

    function numbersHigh() private pure returns (Numbers storage s) {
        bytes32 slot = HIGH;
        assembly {
            s.slot := slot
        }
    }

    function numbersLow() private pure returns (Numbers storage s) {
        bytes32 slot = LOW;
        assembly {
            s.slot := slot
        }
    }

    function high(uint256 at) external view returns (uint256) {
        return numbersHigh().items[at % 4];
    }

    function low(uint256 at, uint256 value) external {
        numbersLow().items[at % 4] = value;
    }
}

// An immutable is a constant in the runtime code, so the index is known.
contract ImmutableIndex {
    uint256[2] internal gap; // 0x0
    uint256[5] internal shares; // 0x2
    uint256[9] internal parts; // 0x7
    uint256 internal immutable OWNER;

    constructor(uint256 owner) {
        OWNER = owner;
    }

    function share(uint256 value) external {
        shares[OWNER % 5] = value;
    }

    function part() external view returns (uint256) {
        return parts[OWNER / (1 << 253)];
    }
}
