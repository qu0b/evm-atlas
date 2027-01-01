// SPDX-License-Identifier: MIT
// For solc 0.1.7 to 0.4.7. The first of them do not know `pragma`.

/// Before 0.4.4, a value goes to its part of a slot with all of its bits. Only the old bits show how wide that is.
contract SharedProbe {
    enum Kind {
        First,
        Second,
        Third
    }

    event Counted(uint256 n);
    event CountedPart(uint64 n);

    address private owner;
    bool private isOpen;
    uint64 private since;
    uint64 private until;
    uint128 private amount;
    bytes4 private id;
    bytes20 private digest;
    int64 private balance;
    uint8 private kind;
    uint256 private total;
    mapping(uint256 => uint256) private counts;
    mapping(uint64 => uint256) private parts;

    function setOwner(address next) {
        owner = next;
    }

    function setAll(address next, bool open, uint64 from, uint64 to, uint128 sum) {
        owner = next;
        isOpen = open;
        since = from;
        until = to;
        amount = sum;
    }

    function setWords(bytes4 first, bytes20 second) {
        id = first;
        digest = second;
    }

    function setBalance(int64 next) {
        balance = next;
    }

    /// A `bool` and an enum have the same width.
    function setKind(uint8 next) {
        kind = next;
    }

    /// The optimizer clears both variables at once, so the cleared bits are more than those of the type.
    function reset(address next) {
        isOpen = false;
        owner = next;
    }

    function restart(uint64 to) {
        amount = 0;
        until = to;
    }

    /// The conversion leaves no trace.
    function convert(uint256 next) {
        owner = address(next);
    }

    /// All bits are used as well.
    function convertAndKeep(uint256 next) {
        owner = address(next);
        total = next;
    }

    function convertAndCount(uint256 next) {
        amount = uint128(next);
        counts[next] += 1;
    }

    function convertAndAdd(uint256 next) {
        amount = uint128(next);
        total += next;
    }

    /// A key is cleaned.
    function keepAndCount(uint64 n) {
        since = n;
        counts[n] += 1;
        parts[n] += 1;
    }

    /// The compiler cleans a number before it makes it wider, so this one was as wide as the sum.
    function add(uint256 n) {
        total += n;
    }

    function take(uint256 n) {
        total -= n;
    }

    function scale(uint256 a, uint256 b) {
        total = a * b;
    }

    function limit(uint256 n, uint256 m) {
        if (total + n > 1000) throw;
        if ((m - 1) / 3 == 2) throw;
    }

    function next(uint256 n) {
        total = n + 1;
    }

    /// What is returned was cleaned as well.
    function twice(uint256 n) returns (uint256) {
        return n * 2;
    }

    function between(uint256 a, uint256 b) returns (uint256) {
        return a - b;
    }

    function price(uint256 n) {
        total = n * 1 ether + now;
    }

    function log(uint256 n) {
        Counted(n + 1);
    }

    function sumOf(uint256[] ns) {
        for (uint256 i = 0; i < ns.length; i++) total += ns[i];
    }

    function valueAt(uint256 i, uint256 j) returns (uint256) {
        return counts[i + j];
    }

    /// The sum is an index, and shows where the elements are.
    function elementAt(uint256[] ns, uint256 i, uint256 j) external returns (uint256) {
        return ns[i + j];
    }

    function copyOf(uint256[] ns, uint256 i, uint256 j) returns (uint256) {
        return ns[i + j] / 2;
    }

    /// The compiler does not clean an enum when it converts it.
    function weigh(Kind which) {
        total += uint256(which);
    }

    /// Cleaned before the sum, or behind it.
    function addPart(uint64 n) {
        total += n;
    }

    function addParts(uint64 n, uint64 m) {
        total = n + m;
    }

    function addToPart(uint64 n) {
        since += n;
    }

    function limitPart(uint64 n) {
        if (n + 1 > 1000) throw;
    }

    function twiceOfPart(uint64 n) returns (uint64) {
        return n * 2;
    }

    function logPart(uint64 n) {
        CountedPart(n + 1);
    }

    function sumOfParts(uint64[] ns) {
        for (uint256 i = 0; i < ns.length; i++) total += ns[i];
    }

    /// Moved to the other end of a word.
    function firstByte(int8[] ns) returns (bytes1) {
        return bytes1(ns[0]);
    }

    function partAt(uint64 i, uint64 j) returns (uint256) {
        return parts[i + j];
    }

    /// Its upper bits are shifted out.
    function hashOfPart(uint64 n) returns (bytes32) {
        return sha3(n + 1);
    }
}
