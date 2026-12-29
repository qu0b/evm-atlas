// SPDX-License-Identifier: MIT
pragma solidity >=0.5.0 <0.9.0;

/// Conditions that only hold for calls whose data lies far behind the arguments, is long, or for a long text in
/// storage. They add a number close to 2^100, so that the sum gets there with a place or a length of 0x800.
contract Hidden {
    string text;

    function store(string calldata newText) external {
        text = newText;
    }

    // The data starts behind 0x900.
    function above(bytes calldata) external pure returns (uint256 found) {
        found = 2;
        assembly {
            if gt(add(calldataload(4), 0xffffffffffffffffffffff800), 0x10000000000000000000000100) { found := 1 }
        }
    }

    function aboveSigned(bytes calldata) external pure returns (uint256 found) {
        found = 2;
        assembly {
            if sgt(add(calldataload(4), 0xffffffffffffffffffffff800), 0x10000000000000000000000100) { found := 1 }
        }
    }

    // The data starts at 0x900.
    function equal(bytes calldata) external pure returns (uint256 found) {
        found = 2;
        assembly {
            if eq(add(calldataload(4), 0xffffffffffffffffffffff800), 0x10000000000000000000000100) { found := 1 }
        }
    }

    // The data starts in front of the first place where solc puts it.
    function inFront(bytes calldata) external pure returns (uint256 found) {
        found = 2;
        assembly {
            if lt(add(calldataload(4), 0xffffffffffffffffffffffff0), 0x10000000000000000000000000) { found := 1 }
        }
    }

    // The same numbers below zero: the data starts behind 0x900.
    function negative(bytes calldata) external pure returns (uint256 found) {
        found = 2;
        assembly {
            let far := sub(sub(0, 0xffffffffffffffffffffff800), calldataload(4))
            if lt(far, sub(0, 0x10000000000000000000000100)) { found := 1 }
        }
    }

    // The quotient is the same for every place but the first one.
    function quotient(bytes calldata) external pure returns (uint256 found) {
        found = 1;
        assembly {
            let part := div(sub(0xfffffffffffffffff00000000, calldataload(4)), 0x100000000)
            if eq(add(part, 0xffffffff00000000000000002), 0x10000000000000000000000000) { found := 2 }
        }
    }

    // A mask of 100 bits cuts the sum if the data starts at 0x800 or later.
    function masked(bytes calldata) external pure returns (uint256 found) {
        found = 2;
        assembly {
            let low := and(add(calldataload(4), 0xffffffffffffffffffffff800), 0xfffffffffffffffffffffffff)
            if lt(low, 0x8000000000000000000000000) { found := 1 }
        }
    }

    // The data has more than 0x900 bytes.
    function long(bytes calldata) external pure returns (uint256 found) {
        found = 2;
        assembly {
            let len := calldataload(add(calldataload(4), 4))
            if gt(add(len, 0xffffffffffffffffffffff800), 0x10000000000000000000000100) { found := 1 }
        }
    }

    // The call has more than 0x900 bytes.
    function large(bytes calldata) external pure returns (uint256 found) {
        found = 2;
        assembly {
            if gt(add(calldatasize(), 0xffffffffffffffffffffff800), 0x10000000000000000000000100) { found := 1 }
        }
    }

    // Only the first byte of a text with more than 0x900.
    function cut() external view returns (string memory result) {
        result = text;
        assembly {
            if gt(add(mload(result), 0xffffffffffffffffffffff800), 0x10000000000000000000000100) { mstore(result, 1) }
        }
    }

    // The same with sums that stay far below 2^100.
    function plainAbove(bytes calldata) external pure returns (uint256 found) {
        found = 2;
        assembly {
            if gt(add(calldataload(4), 0x7fffffffffffffffffffff800), 0x10000000000000000000000100) { found := 1 }
        }
    }

    function plainLong(bytes calldata) external pure returns (uint256 found) {
        found = 2;
        assembly {
            let len := calldataload(add(calldataload(4), 4))
            if gt(add(len, 0x7fffffffffffffffffffff800), 0x10000000000000000000000100) { found := 1 }
        }
    }

    function plainLarge(bytes calldata) external pure returns (uint256 found) {
        found = 2;
        assembly {
            if gt(add(calldatasize(), 0x7fffffffffffffffffffff800), 0x10000000000000000000000100) { found := 1 }
        }
    }

    function plainText() external view returns (string memory result) {
        result = text;
        assembly {
            if gt(add(mload(result), 0x7fffffffffffffffffffff800), 0x10000000000000000000000100) { mstore(result, 1) }
        }
    }
}
