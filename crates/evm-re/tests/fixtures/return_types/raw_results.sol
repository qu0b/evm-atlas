// SPDX-License-Identifier: MIT
pragma solidity >=0.4.16 <0.8.2;

/// The same slots, returned by the encoder of solc and by inline assembly, which cleans nothing.
contract RawResults {
    address owner;
    uint256 number;
    mapping(uint256 => address) owners;

    function encodedAddress() external view returns (address) { return owner; }
    function encodedNumber() external view returns (uint256) { return number; }
    function encodedPair(uint256 id) external view returns (address, uint256) { return (owners[id], number); }
    function encodedText() external pure returns (string memory) { return "text"; }
    function encodedWidened() external view returns (uint256) { return uint256(uint8(number)); }

    function rawAddress() external view returns (address) { assembly { mstore(0, sload(0)) return(0, 32) } }
    function rawNumber() external view returns (uint256) { assembly { mstore(0, sload(1)) return(0, 32) } }
    function rawAtPointer() external view returns (address) { assembly { let p := mload(64) mstore(p, sload(0)) return(p, 32) } }
    function rawPair() external view returns (address, bool) { assembly { let p := mload(64) mstore(p, sload(0)) mstore(add(p, 32), sload(1)) return(p, 64) } }
    function rawOne() external pure returns (bool) { assembly { mstore(0, 1) return(0, 32) } }
    function rawMinusOne() external pure returns (int8) { assembly { mstore(0, not(0)) return(0, 32) } }
    function rawHash() external pure returns (bytes32) { assembly { mstore(0, 0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925) return(0, 32) } }
    function rawMasked() external view returns (uint8) { assembly { mstore(0, and(sload(1), 0xff)) return(0, 32) } }

    function either(uint256 id) external view returns (address) {
        if (id == 7) { assembly { mstore(0, sload(0)) return(0, 32) } }
        return owners[id];
    }
}
