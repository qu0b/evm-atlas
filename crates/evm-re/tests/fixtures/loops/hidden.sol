// SPDX-License-Identifier: MIT
pragma solidity >=0.5.0;

/// Loops that do something in a later round which the first ones do not show.
contract Hidden {
    uint256 first;
    uint256 second;
    mapping(uint256 => uint256) values;

    event Seen(uint256 value);

    /// `c` changes in the first round, `b` in the second one, and `a` in the third one.
    function late(uint256 n) external pure returns (uint256 a) {
        uint256 b;
        uint256 c;
        for (uint256 i = 0; i < n; i++) {
            a = b;
            b = c;
            c = 7;
        }
    }

    /// Memory that the round before has written.
    function remembers(uint256 n) external pure returns (uint256 found) {
        assembly {
            mstore(0, 5)
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                found := add(mul(found, 3), mload(0))
                mstore(0, add(i, 11))
            }
        }
    }

    /// Part of a word that the round before has written.
    function piece(uint256 n) external pure returns (uint256 found) {
        assembly {
            mstore(0, 0)
            for { let i := 0 } lt(i, n) { i := add(i, 1) } {
                found := xor(found, mload(0))
                mstore8(3, i)
            }
        }
    }

    /// An address that grows out of its type in some round.
    function grows(address start, uint256 n) external pure returns (uint256 word) {
        assembly {
            word := and(start, 0xffffffffffffffffffffffffffffffffffffffff)
            for { let i := 0 } lt(i, n) { i := add(i, 1) } { word := add(mul(word, 0x100000001), i) }
        }
    }

    /// A flag that turns, and one that is a flag in the first round only.
    function turns(uint256 n) external pure returns (uint256 found) {
        bool even = true;
        uint256 count = 1;
        for (uint256 i = 0; i < n; i++) {
            if (even) found = found + count;
            even = !even;
            count = count * 3 - 1;
        }
    }

    /// A slot that is one of its own mapping in a later round.
    function chain(uint256 from, uint256 n) external returns (uint256) {
        uint256 at = from;
        for (uint256 i = 0; i < n; i++) {
            uint256 before = values[at];
            values[from] = i + 40;
            at = before;
        }
        return at;
    }

    /// The condition was read before the loop, and the loop changes what it was read from.
    function cached(uint256 by) external {
        uint256 limit = first;
        for (uint256 i = 0; i < limit; i++) {
            first = first + by;
            if (first > second) break;
        }
        second = limit;
    }

    /// The loop writes the slot that it begins with, and what is behind it needs what was there before.
    function replaced(uint256 n) external returns (uint256) {
        uint256 old = first;
        while (first > n) first = first / 3;
        emit Seen(old);
        return old ^ first;
    }

    /// Leaves in three ways, and does something else behind the loop for each.
    function leaves(uint256 n, uint256 a, uint256 b) external returns (uint256) {
        uint256 i = 0;
        for (; i < n; i++) {
            if (values[i] == a) return i;
            if (values[i] == b) break;
            second = i;
        }
        if (i == n) return 1000;
        first = i;
        return 2000;
    }

    /// The first round is not like the others: the check is at the end.
    function atLeastOnce(uint256 x) external returns (uint256 count) {
        do {
            count++;
            first = x;
            x = x / 7;
        } while (x > 3);
    }

    /// The same length for the first text that is tried, and another one for others.
    function sized(string calldata text, uint256 n) external pure returns (uint256 found) {
        uint256 k = 0;
        for (uint256 i = 0; i < n; i++) {
            found = found + k;
            k = bytes(text).length;
        }
    }

    /// The rounds are as many as the text has bytes.
    function counted(string calldata text) external pure returns (uint256 found) {
        for (uint256 i = 0; i < bytes(text).length; i++) found = found * 2 + i;
    }

    /// A counter that passes zero, and one that solc checks.
    function around(uint256 n) external pure returns (uint256 found) {
        assembly {
            for { let i := sub(0, 3) } iszero(eq(i, n)) { i := add(i, 1) } { found := add(found, i) }
        }
    }
}
