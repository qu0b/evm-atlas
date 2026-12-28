// SPDX-License-Identifier: MIT
// For solc 0.4.22 to 0.7.6, whose ABI coder v1 clears unused bits and rejects no value.
pragma solidity >=0.4.22;

/// The source rejects numbers that do not fit, as safe casts do. That says nothing about the decoder, neither for
/// these functions nor for the setters.
contract CastProbe {
    address private owner;
    uint24 private fee;

    function toUint160(uint256 y) external pure returns (uint160 z) {
        require((z = uint160(y)) == y);
    }

    function toUint128(uint256 y) external pure returns (uint128 z) {
        require((z = uint128(y)) == y);
    }

    function toInt128(int256 y) external pure returns (int128 z) {
        require((z = int128(y)) == y);
    }

    function setOwner(address to) external {
        require(msg.sender == owner);
        owner = to;
    }

    function setFee(uint24 to) external {
        require(msg.sender == owner);
        fee = to;
    }
}
