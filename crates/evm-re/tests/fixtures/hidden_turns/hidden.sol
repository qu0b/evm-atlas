// SPDX-License-Identifier: MIT
pragma solidity >=0.5.0 <0.9.0;

interface Other {
    function ask() external returns (uint256);
}

/// What these functions do for a long text in storage, or for a large answer of another contract, shows only behind a
/// size at which something else turns. Each condition was met by a call in an EVM.
contract Hidden {
    string text;

    function store(string calldata newText) external {
        text = newText;
    }

    // Texts of more than 2,000 bytes.
    function nested() external view returns (string memory result) {
        result = text;
        assembly {
            if gt(mload(result), 1000) { if gt(mload(result), 2000) { mstore(result, 1) } }
        }
    }

    // 1,500 bytes. The branch only changes a number.
    function later() external view returns (string memory result) {
        result = text;
        assembly {
            let seen := 0
            if gt(mload(result), 1000) { seen := mload(result) }
            if eq(seen, 1500) { mstore(result, 1) }
        }
    }

    // 2,029 bytes, and other long texts that leave the rest 13.
    function rest() external view returns (string memory result) {
        result = text;
        assembly {
            let seen := 0
            if eq(and(mload(result), 31), 13) { seen := mload(result) }
            if gt(seen, 2000) { mstore(result, 1) }
        }
    }

    // More than 1,500 bytes: the difference has wrapped, and is not one of the first numbers behind that.
    function wrapped() external view returns (string memory result) {
        result = text;
        assembly {
            let left := sub(1000, mload(result))
            if and(gt(left, 2000), lt(left, sub(0, 500))) { mstore(result, 1) }
        }
    }

    // 1,024 bytes. For 96, 160, and 224 bytes, the word shrinks evenly.
    function exclusive() external view returns (string memory result) {
        result = text;
        assembly {
            if gt(xor(mload(result), 0x400003e8), 0x400007d0) { mstore(result, 1) }
        }
    }

    // 2,048 bytes, where the sum grows out of the mask.
    function masked() external view returns (string memory result) {
        result = text;
        assembly {
            if lt(and(add(mload(result), 0xfffff800), 0xffffffff), 0x80000000) { mstore(result, 1) }
        }
    }

    // 128 bytes. For 96, 160, and 224 bytes, the half leaves the rest 16.
    function half() external view returns (string memory result) {
        result = text;
        assembly {
            if iszero(and(shr(1, mload(result)), 31)) { mstore(result, 1) }
        }
    }

    // 4 bytes. Both quotients are 0, 1, and 2 for 1, 16, and 31 bytes.
    function steps() external view returns (string memory result) {
        result = text;
        assembly {
            let len := mload(result)
            if sub(div(add(len, 8), 16), div(add(len, 12), 16)) { mstore(result, 1) }
        }
    }

    // More than 2,000 bytes, asked for in the same ways.
    function wrappedAnswer(address who) external returns (uint256 result) {
        result = Other(who).ask();
        assembly {
            let left := sub(1000, returndatasize())
            if and(gt(left, 2000), lt(left, sub(0, 500))) { result := 1 }
        }
    }

    function exclusiveAnswer(address who) external returns (uint256 result) {
        result = Other(who).ask();
        assembly {
            if gt(xor(returndatasize(), 0x400003e8), 0x400007d0) { result := 1 }
        }
    }

    function maskedAnswer(address who) external returns (uint256 result) {
        result = Other(who).ask();
        assembly {
            if lt(and(add(returndatasize(), 0xfffff800), 0xffffffff), 0x80000000) { result := 1 }
        }
    }

    function laterAnswer(address who) external returns (uint256 result) {
        result = Other(who).ask();
        assembly {
            let seen := 0
            if gt(returndatasize(), 1000) { seen := returndatasize() }
            if eq(seen, 3000) { result := 1 }
        }
    }

    function restAnswer(address who) external returns (uint256 result) {
        result = Other(who).ask();
        assembly {
            let seen := 0
            if eq(and(returndatasize(), 31), 13) { seen := returndatasize() }
            if gt(seen, 2000) { result := 1 }
        }
    }

    // It overwrites the last byte of a word that is far behind it.
    function coveredAnswer(address who) external returns (uint256 result) {
        result = Other(who).ask();
        assembly {
            let free := mload(0x40)
            mstore(add(free, 0x800), 7)
            returndatacopy(free, 0, returndatasize())
            if sub(and(mload(add(free, 0x800)), 0xff), 7) { result := 1 }
        }
    }

    // Two answers that leave the rests 5 and 7. Neither of them alone does it.
    function twoAnswers(address who, address other) external returns (uint256 result) {
        uint256 first;
        result = Other(who).ask();
        assembly { first := returndatasize() }
        uint256 second = Other(other).ask();
        assembly {
            if and(eq(and(first, 31), 5), eq(and(returndatasize(), 31), 7)) { result := 1 }
        }
        if (second == 0) result = 0;
    }

    // The same without a condition, and with one that nothing meets. An empty body above has to come from the condition.
    function plain() external view returns (string memory result) {
        result = text;
    }

    function endless() external view returns (string memory result) {
        result = text;
        assembly {
            if gt(mload(result), 0x10000000000) { mstore(result, 1) }
        }
    }

    function plainAnswer(address who) external returns (uint256 result) {
        result = Other(who).ask();
    }

    function endlessAnswer(address who) external returns (uint256 result) {
        result = Other(who).ask();
        assembly {
            if gt(add(returndatasize(), 31), 0x10000000000) { result := 1 }
        }
    }

    function plainAnswers(address who, address other) external returns (uint256 result) {
        result = Other(who).ask();
        if (Other(other).ask() == 0) result = 0;
    }
}
