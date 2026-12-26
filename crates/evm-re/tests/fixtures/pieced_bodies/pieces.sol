// SPDX-License-Identifier: MIT
pragma solidity >=0.5.0;

/// Hashes data of any size, puts words together from pieces, extends signs, and divides by anything.
contract Pieces {
    uint256 number;
    address owner;
    int24 tick;
    uint64 stamp;
    mapping(address => uint256) nonces;

    // Hashes of whole words, up to five and more.
    function domain() external view returns (bytes32) {
        return keccak256(abi.encode(uint256(7), number, address(this)));
    }
    function order(uint256 a, address b, uint256 c, bool d) external view returns (bytes32) {
        return keccak256(abi.encode(a, b, c, d, nonces[b], number, owner));
    }
    // Hashes of pieces without padding.
    function signedDigest(bytes32 a, bytes32 b) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1901", a, b));
    }
    function created(bytes32 salt) external view returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(hex"ff", address(this), salt, bytes32(uint256(3)))))));
    }
    function narrow(uint16 a, address b, bytes4 c, bytes1 d) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(a, b, c, d));
    }
    // Without padding the first two are three bytes and one, and as words they have copies of the sign.
    function signs(int24 a, int8 b, int24 c) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(a, b, int256(c)));
    }
    function nested(uint256 a, address b, uint256 c) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1901", keccak256(abi.encode(a, b, c))));
    }
    // A mapping that is written by hand: the key and the slot are pieces.
    function handover(address who) external view returns (uint256 word) {
        assembly {
            mstore(0x0c, 0x389a75e1)
            mstore(0x00, who)
            word := sload(keccak256(0x0c, 0x20))
        }
    }
    function pair(uint128 low, uint128 high) external pure returns (uint256) {
        return uint256(high) << 128 | low;
    }
    function marked(address who) external pure returns (uint256) {
        return uint256(uint160(who)) << 96 | 0x1234;
    }
    function stampOf() external view returns (uint32) { return uint32(block.timestamp); }
    function shifted(address who) external pure returns (uint256) { return uint256(uint160(who)) << 96; }
    // Numbers with a sign.
    function tickOf() external view returns (int24) { return tick; }
    function low(uint256 word) external pure returns (int256 result) { assembly { result := signextend(3, word) } }
    function lowest(uint256 word) external pure returns (int256 result) { assembly { result := signextend(0, word) } }
    // Quotients whose divisor may be zero.
    function ratio(uint256 a, uint256 b) external pure returns (uint256 result) { assembly { result := div(a, b) } }
    function rest(uint256 a) external view returns (uint256 result) { result = number; assembly { result := mod(a, result) } }
    function share(uint256 a, uint256 b) external view returns (uint256 result) {
        uint256 all = number;
        assembly { result := div(mul(a, all), add(b, all)) }
    }
}
