// SPDX-License-Identifier: MIT
// For solc 0.1.7 to 0.4.7. The first of them do not know `pragma`.

/// Before 0.4.4, only the bits that the code clears in a slot show an address. Here other variables come close to that:
/// they fill a slot up to its end, or have 160 bits together.
contract PackedProbe {
    address private owner;
    uint96 private rest;

    uint128 private low;
    uint128 private high;

    uint128 private sum;
    uint32 private count;
    bool private isOpen;

    uint64 private since;
    address private next;
    bool private isLast;

    function setRest(uint96 n) {
        rest = n;
    }

    function setHalves(uint128 a, uint128 b) {
        low = a;
        high = b;
    }

    function setOwnerAndRest(address a, uint96 n) {
        owner = a;
        rest = n;
    }

    function setRestAndOwner(address a, uint96 n) {
        rest = n;
        owner = a;
    }

    function setMiddle(uint64 n, address a, bool b) {
        isLast = b;
        next = a;
        since = n;
    }

    /// The optimizer clears `sum` and `count` at once, and then `count` again.
    function restartWith(uint128 a, uint32 n) {
        count = 0;
        sum = a;
        count = n;
    }

    /// It does the same here, and nothing follows.
    function clearAndSet(uint128 a) {
        count = 0;
        sum = a;
    }
}
