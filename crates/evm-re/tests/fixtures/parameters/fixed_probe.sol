// SPDX-License-Identifier: MIT
// Repo-owned source for the `parameters` compiler matrix (solc 0.7.6 to 0.8.28).
// Arrays of constant size next to data that is as long as the calldata says.
pragma solidity >=0.7.0;
pragma experimental ABIEncoderV2;

contract FixedProbe {
    struct Mixed {
        bytes data;
        uint256[2] pair;
        address owner;
    }

    struct Words {
        bytes data;
        uint256[4] words;
    }

    struct Outer {
        Words inner;
        uint256 count;
    }

    struct Named {
        string name;
        uint256[4] words;
    }

    uint256 private total;
    address private last;

    // The word behind the array is no element of it.
    function behind(Mixed calldata a) external {
        Mixed memory m = a;
        last = m.owner;
        total = m.pair[1];
    }

    // The first member is an offset to another one, and the end of the array there is not that of a string.
    function inside(Outer calldata a) external {
        Words memory m = a.inner;
        total = a.count + m.words[1];
    }

    function listed(Outer[] calldata a) external {
        Words memory m = a[0].inner;
        total = a[0].count + m.words[1];
    }

    // Here a string is.
    function named(Named calldata a) external {
        Named memory m = a;
        total = bytes(m.name).length + m.words[1];
    }

    // The code compares a place that it computes from the length.
    function ends(string calldata a) external {
        require(bytes(a)[bytes(a).length - 1] == 0x2e);
        total = bytes(a).length;
    }
}
