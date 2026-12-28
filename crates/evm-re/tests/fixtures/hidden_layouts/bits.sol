// SPDX-License-Identifier: MIT
pragma solidity >=0.4.26;

/// Functions that look at the bits of an argument that its type does not have. Decoders before solc 0.8 take calls with
/// any such bits, later ones refuse them. The twins only use the value.
contract Bits {
    address public owner;
    uint256 public done;
    mapping(address => uint256) public balances;

    function ofAddress(address a) external returns (address) {
        uint256 raw;
        assembly { raw := calldataload(4) }
        if (raw / 2**160 == 0x1234) owner = msg.sender;
        return a;
    }
    function ofBool(bool a) external returns (bool) {
        uint256 raw;
        assembly { raw := calldataload(4) }
        if (raw == 2) owner = msg.sender;
        return a;
    }
    function ofBytes4(bytes4 a) external returns (bytes4) {
        uint256 raw;
        assembly { raw := calldataload(4) }
        if (raw % 2**224 == 7) owner = msg.sender;
        return a;
    }
    function ofNumber(uint8 a) external returns (uint8) {
        uint256 raw;
        assembly { raw := calldataload(4) }
        if (raw > 300) owner = msg.sender;
        return a;
    }
    function ofSigned(int16 a) external returns (int16) {
        int256 raw;
        assembly { raw := calldataload(4) }
        if (raw < -40000) owner = msg.sender;
        return a;
    }
    /// The element of a list.
    function ofElement(address[2] a) external returns (uint256) {
        uint256 raw;
        assembly { raw := calldataload(0x24) }
        if (raw / 2**160 == 0x1234) owner = msg.sender;
        a;
        return 7;
    }
    /// It decides which slot is written.
    function ofSlot(address a, uint256 b) external returns (address) {
        assembly { sstore(calldataload(4), b) }
        return a;
    }

    function plainAddress(address a) external returns (address) { done = 1; return a; }
    function plainBool(bool a) external returns (bool) { if (a) done = 2; return a; }
    function plainBytes4(bytes4 a) external returns (bytes4) { done = 3; return a; }
    function plainNumber(uint8 a) external returns (uint8) { done = a; return a; }
    function plainSigned(int16 a) external returns (int16) { if (a < 0) done = 4; return a; }
    function plainKey(address a, uint256 b) external returns (bool) { balances[a] = b; return true; }
    function plainElement(address[2]) external returns (uint256) { done = 5; return 7; }
}
