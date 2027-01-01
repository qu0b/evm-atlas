// SPDX-License-Identifier: MIT
// Repo-owned source for the `parameters` compiler matrix (solc 0.4.19 to 0.8.28).
// The decoder loads none of the elements of an array of constant size in the calldata: the source loads each one where
// it uses it, as often as it does. So the first load can belong to a conversion and not to the type.
pragma solidity >=0.4.19 <0.9.0;
// A build adds `pragma abicoder v1;` for 0.8, `pragma experimental ABIEncoderV2;` for a mode that ends with `-v2`, and
// writes the parameters without `calldata` before 0.5.

contract AccessProbe {
    uint256 private total;
    address private owner;
    mapping(uint256 => uint256) private marks;
    address private constant FIXED = 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2;

    // One element is converted to a `uint8` before all of it is used.
    function converted(uint256[3] calldata words) external {
        if (uint8(words[2]) == 5) total = 1;
        marks[2] = words[2];
    }

    function convertedInLoop(uint256[2] calldata words) external {
        for (uint256 i = 0; i < 2; i++) {
            if (uint8(words[i]) == 5) total += 1;
            marks[i] = words[i];
        }
    }

    // The other way around.
    function convertedLast(uint256[3] calldata words) external {
        marks[2] = words[2];
        if (uint8(words[2]) == 5) total = 1;
    }

    // Without a condition, all of this can be one block of code.
    function stored(uint256[3] calldata words) external {
        total = uint8(words[2]);
        marks[7] = words[2];
    }

    // No type fits both conversions, and nothing uses all bits.
    function taken(uint256[3] calldata words) external {
        if (words[2] & (0xff << 248) == (1 << 248)) total = 1;
        if (address(uint160(words[2])) == FIXED) total = 2;
    }

    // These are narrow, and are used in the same way.
    function numbers(uint8[3] calldata words) external {
        if (words[2] == 5) total = 1;
        marks[2] = words[2];
    }

    function addresses(address[3] calldata words) external {
        if (words[2] == FIXED) total = 1;
        owner = words[2];
    }

    function numbersInLoop(uint8[2] calldata words) external {
        for (uint256 i = 0; i < 2; i++) {
            if (words[i] == 5) total += 1;
            marks[i] = words[i];
        }
    }

    // A decoder loads these, and assembly reads them again, with all bits.
    function readAgain(address who, uint8 kind) external {
        owner = who;
        total = kind;
        if (total == 3) {
            assembly {
                sstore(7, calldataload(4))
                sstore(8, calldataload(36))
            }
        }
    }

    function noted(address who, uint256 amount) external {
        assembly {
            log2(0, 0, calldataload(4), calldataload(36))
        }
        if (who == FIXED) total = amount;
        owner = who;
    }
}
