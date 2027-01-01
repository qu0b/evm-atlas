// SPDX-License-Identifier: MIT
// For solc 0.4.22 to 0.7.6, whose ABI coder v1 clears unused bits and rejects no value. Before 0.5.0, remove the word
// `calldata` twice: solc does not know it yet, and the lists of external functions are always there.
pragma solidity >=0.4.22;

/// The source converts numbers to an enum. That is checked in the same way as an enum that the decoder has loaded, but
/// only the decoder clears the unused bits.
contract EnumProbe {
    enum Kind { A, B, C }

    Kind private kind;
    mapping(uint256 => Kind) private kinds;

    function convert(uint256 number) external {
        kind = Kind(number);
    }

    function store(Kind to) external {
        kind = to;
    }

    function compare(uint256 number) external view returns (bool) {
        return Kind(number) == kind;
    }

    function same(Kind other) external view returns (bool) {
        return other == kind;
    }

    function convertAt(uint256 key, uint256 number) external {
        kinds[key] = Kind(number);
    }

    function storeAt(uint256 key, Kind to) external {
        kinds[key] = to;
    }

    function convertByte(uint8 number) external {
        kind = Kind(number);
    }

    function convertFirst(uint256[] calldata numbers) external {
        kind = Kind(numbers[0]);
    }

    function storeFirst(Kind[] calldata list) external {
        kind = list[0];
    }
}
