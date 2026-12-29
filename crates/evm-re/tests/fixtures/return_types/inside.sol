// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity >=0.4.22;
pragma experimental ABIEncoderV2;

/// Structs with a list of structs or another struct in them, and lists and texts that look like such structs.
contract Inside {
    struct Pair { address who; uint256 much; }
    struct Last { uint128 a; uint256[] list; }
    struct Behind { address a; uint64 b; Pair[] pairs; }
    struct Between { uint128 a; Pair[] pairs; uint128 b; }
    struct Front { Pair[] pairs; uint256 a; }
    struct Outer { Last inner; uint256 a; }
    struct Long { address a; uint256 b; uint256 c; uint256 d; uint256 e; address f; uint96 g; address h; uint96 i; address j; uint96 k; }

    mapping(uint256 => Last) lasts;
    mapping(uint256 => Behind) behinds;
    mapping(uint256 => Between) betweens;
    mapping(uint256 => Front) fronts;
    mapping(uint256 => Outer) outers;
    uint256[] numbers;
    string note;

    function last(uint256 k) external view returns (Last memory) { return lasts[k]; }
    function behind(uint256 k) external view returns (Behind memory) { return behinds[k]; }
    function between(uint256 k) external view returns (Between memory) { return betweens[k]; }
    function front(uint256 k) external view returns (Front memory) { return fronts[k]; }
    function outer(uint256 k) external view returns (Outer memory) { return outers[k]; }

    function allNumbers() external view returns (uint256[] memory) { return numbers; }
    function squares(uint256 n) external pure returns (uint256[] memory r) {
        r = new uint256[](n);
        for (uint256 i = 0; i < n; i++) r[i] = i * i;
    }
    /// No struct has a member that far behind its start and leaves out what is in between.
    function amounts(uint256 n) external view returns (uint256[] memory r) {
        r = new uint256[](n);
        r[0] = 1000000; r[1] = numbers.length; r[2] = 3200;
    }
    /// Its elements lead behind themselves like the distances in a struct.
    function distances() external pure returns (uint256[] memory r) {
        r = new uint256[](4);
        r[0] = 64; r[1] = 96; r[2] = 128; r[3] = 160;
    }
    /// More of them than the walk follows one by one.
    function many() external view returns (uint256[] memory r) {
        r = new uint256[](40);
        r[0] = 64; r[1] = 96; r[30] = 1600; r[31] = numbers.length;
    }
    /// As long as a struct with a list and a number is without the list.
    function oneOfTwo(bool long) external pure returns (string memory) {
        if (long) return "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        return "short";
    }
    /// The data of the text are values that were cleaned.
    function values(uint256 a, uint96 b) external view returns (bytes memory) {
        Long memory all = Long(msg.sender, a, 0, numbers.length, a, address(0), b, msg.sender, uint96(block.timestamp), msg.sender, 0);
        return abi.encode(all);
    }
    /// The data of the text look like such a struct.
    function encoded(uint256 a) external view returns (bytes memory) { return abi.encode(a, note, a); }
}
