// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity >=0.5.0;
pragma experimental ABIEncoderV2;

// These depend on how long an argument is, or on what is in it, except for the last four. Solidity has no
// stack for what `deep` returns if it is written as one expression.
contract Lookalikes {
    function isSignature(bytes calldata data) external pure returns (bool) { return data.length == 65; }
    function notHundred(bytes calldata data) external pure returns (uint256) { require(data.length != 100); return 1; }
    function isLong(bytes calldata data) external pure returns (uint256) { return data.length > 1000 ? 1 : 2; }
    function isEndless(bytes calldata data) external pure returns (uint256) { return data.length > 100000 ? 1 : 2; }
    function isEmpty(bytes calldata data) external pure returns (uint256) { return data.length == 0 ? 1 : 2; }
    function hasOne(bytes calldata data) external pure returns (uint256) { return data.length == 1 ? 1 : 2; }
    function length(bytes calldata data) external pure returns (uint256) { return data.length; }
    function starts(bytes calldata data) external pure returns (uint256) { return data.length > 0 && data[0] == 0x05 ? 1 : 2; }
    function isOdd(bytes calldata data) external pure returns (uint256) { return data.length % 2 == 1 ? 1 : 2; }
    function hasRest(bytes calldata data) external pure returns (uint256) { return data.length % 32 == 7 ? 1 : 2; }
    function isRound(bytes calldata data) external pure returns (uint256) { return data.length % 1000 == 500 ? 1 : 2; }
    function hasPeople(bytes calldata data) external pure returns (uint256) { return data.length / 20 == 3 ? 1 : 2; }
    function isNarrow(bytes calldata data) external pure returns (uint256) { return uint8(data.length) == 5 ? 1 : 2; }
    function hasBits(bytes calldata data) external pure returns (uint256) { return data.length >> 6 == 9 ? 1 : 2; }
    function areEven(bytes calldata a, bytes calldata b) external pure returns (uint256) { return a.length == b.length ? 1 : 2; }
    function areHundred(bytes calldata a, uint256[] calldata b) external pure returns (uint256) { return a.length + b.length == 100 ? 1 : 2; }
    function isCrowd(uint256[] calldata l) external pure returns (uint256) { return l.length > 99 ? 1 : 2; }
    function isLater(uint256[] calldata l, bytes calldata d) external pure returns (uint256) { if (l.length > 50) { if (d.length == 77) return 3; } return 2; }
    function isKnown(bytes calldata data) external pure returns (uint256) { return keccak256(data) == 0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470 ? 1 : 2; }
    function isMore(bool flag, bytes calldata data) external pure returns (uint256 r) { uint256 n = data.length; assembly { r := add(1, lt(flag, n)) } }
    function isLess(bytes calldata data) external pure returns (uint256 r) { uint256 n = data.length; assembly { r := add(1, gt(sub(n, 4), 0xffffffffffffffffffff)) } }
    function overwritten(bytes calldata data) external pure returns (uint256 r) { uint256 n = data.length; assembly { mstore(0x60, 0) mstore(n, 7) r := eq(mload(0x20), 7) mstore(0x40, 0x80) } }
    function bigger(bytes calldata data) external pure returns (uint256) { return msg.data.length > 5000 ? 1 : 2; }
    function second(uint256[2] calldata l) external pure returns (uint256) { return l[1]; }
    function isOver(bytes calldata data) external pure returns (uint256 r) { uint256 n = data.length; assembly { r := add(1, gt(sub(300, n), 0xffffffffffffffffffff)) } }
    function narrowed(int24 x) external pure returns (int8) { return int8(x); }
    function isFar(bool flag, bytes calldata data) external pure returns (uint256 r) { uint256 n = data.length; assembly { r := add(1, lt(or(flag, 4096), n)) } }
    function deep(uint256 x, bytes calldata, bytes calldata, bytes calldata, bytes calldata) external pure returns (uint256 a, uint256 b, uint256 c, uint256 d, uint256 e) { a = 1; b = 2; c = 3; d = 4; e = x; }
    function shallow(uint256 x, bytes calldata, bytes calldata) external pure returns (uint256 a, uint256 b, uint256 c, uint256 d, uint256 e) { a = 1; b = 2; c = 3; d = 4; e = x; }
    function isNegative(int24 x) external pure returns (bool) { return x < 0; }
    function untouched(bytes calldata data) external pure returns (uint256 r) { uint256 n = data.length; assembly { mstore(add(mload(0x40), n), 7) r := eq(mload(0x20), 7) } }
}
