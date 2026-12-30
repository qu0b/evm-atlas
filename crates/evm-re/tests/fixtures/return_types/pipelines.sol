// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;

/// Results that were cleaned before the encoder got them, converted without a trace, or constant.
contract Pipelines {
    enum Phase {
        First,
        Second,
        Third
    }
    struct Entry {
        address account;
        uint64 time;
        bool on;
    }

    address internal who;
    uint8 internal small;
    int24 internal tick;
    bool internal on;
    Phase internal phase;
    mapping(uint256 => Entry) internal entries;

    function fill(uint256 i, address a, uint64 t, bool b, int24 k, uint8 s, Phase p) external {
        (who, small, tick, on, phase) = (a, s, k, b, p);
        entries[i] = Entry(a, t, b);
    }

    function half(uint8 x) internal view returns (uint8) {
        return x > 100 ? small : x / 2;
    }

    // Addresses, and numbers that were made from them.
    function owner() external view returns (address) { return who; }
    function ownerPart() external view returns (uint160) { return uint160(who); }
    function ownerAsNumber() external view returns (uint256) { return uint256(uint160(who)); }
    function ownerOrNone(bool a) external view returns (address) { return a ? address(0) : who; }

    // Narrow variables, and whole words that were made from them.
    function smallOne() external view returns (uint8) { return small; }
    function smallAsNumber() external view returns (uint256) { return small; }
    function smallOrFive(bool a) external view returns (uint8) { return a ? 5 : small; }
    function numberOrFive(bool a) external view returns (uint256) { return a ? 5 : small; }
    function tickNow() external view returns (int24) { return tick; }
    function tickAsNumber() external view returns (int256) { return tick; }
    function flag() external view returns (bool) { return on; }
    function flagAsNumber() external view returns (uint256) { return on ? 1 : 0; }
    function halfOf(uint8 a) external view returns (uint8) { return half(a); }
    function halfAsNumber(uint8 a) external view returns (uint256) { return half(a); }

    // Constants.
    function role() external pure returns (bytes32) { return keccak256("ROLE"); }
    function noRole() external pure returns (bytes32) { return 0; }
    function fee() external pure returns (uint256) { return 10000; }
    function decimals() external pure returns (uint8) { return 18; }
    function weth() external pure returns (address) { return 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2; }
    function longNumber() external pure returns (uint256) { return 1097077688018008265106216665536940668749033598146; }
    function minusFive() external pure returns (int256) { return -5; }
    function minusSix() external pure returns (int8) { return -6; }
    function lastPhase() external pure returns (Phase) { return Phase.Third; }
    function phaseNow() external view returns (Phase) { return phase; }

    // Several words.
    function entry(uint256 i) external view returns (address, uint64, bool) {
        Entry storage e = entries[i];
        return (e.account, e.time, e.on);
    }
    function entryAsNumbers(uint256 i) external view returns (uint256, uint256) {
        Entry storage e = entries[i];
        return (uint160(e.account), e.time);
    }
    function mixed() external view returns (uint256, uint8, address) { return (small, small, who); }

    // Inline assembly returns what is there. It does not clean, so a missing cleanup says nothing about the type.
    function flagByHand() external view returns (bool) {
        bool v = on;
        require(small > 2);
        assembly { mstore(mload(0x40), v) return(mload(0x40), 0x20) }
    }
    function smallByHand() external view returns (uint8) {
        uint8 v = small;
        if (v > 100) v = 7;
        assembly { mstore(mload(0x40), v) return(mload(0x40), 0x20) }
    }
    function ownerByHand() external view returns (address) {
        address v = who;
        require(v != address(0));
        assembly { let p := mload(0x40) mstore(p, v) return(mload(0x40), sub(add(p, 0x20), p)) }
    }
    function numberByHand() external view returns (uint256) {
        uint256 v = small;
        if (v > 100) v = 7;
        assembly { mstore(mload(0x40), v) return(mload(0x40), 0x20) }
    }
}
