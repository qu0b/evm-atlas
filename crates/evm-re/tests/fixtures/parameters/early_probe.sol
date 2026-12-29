// SPDX-License-Identifier: MIT
// Repo-owned source for the `parameters` compiler matrix (solc 0.4.26 to 0.7.6).
// ABI coder v1 cleans a value where it loads it. Both functions of each pair store the same words.
pragma solidity >=0.4.22 <0.8.0;

contract EarlyProbe {
    uint64 private small;
    address private last;
    uint256 private total;

    function declared(uint64 a, address b) public {
        small = a;
        last = b;
    }

    function converted(uint256 a, uint256 b) public {
        small = uint64(a);
        last = address(uint160(b));
    }

    function tagged(bytes4 a, uint8 b) public {
        total = uint256(keccak256(abi.encodePacked(a, b)));
    }

    function cut(bytes32 a, uint256 b) public {
        total = uint256(keccak256(abi.encodePacked(bytes4(a), uint8(b))));
    }

    // Only the second use needs a conversion.
    function twice(uint256 a) public {
        total = a;
        small = uint64(a);
    }

    // Only a condition looks at the second word.
    function flagged(uint256 a, bool b) public {
        if (b) total = a;
    }

    function counted(uint256 a, uint256 b) public {
        if (b != 0) total = a;
    }

    // The elements of a list in memory are cleaned where the function uses them.
    function paid(address[] memory a, uint256 b) public {
        for (uint256 i = 0; i < a.length; i++) {
            last = a[i];
        }
        total = b;
    }
}
