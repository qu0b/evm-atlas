// SPDX-License-Identifier: MIT
// Repo-owned source for the `long_keys` compiler matrix (solc 0.5.17 to 0.7.6, which use ABI coder v1 by default).
pragma solidity >=0.5.17 <0.8.0;

// Each key has more than two words, and solc copies it in a loop in front of the slot.
contract LongKeyProbe {
    uint256 private plain; // 0
    mapping(bytes => uint256) private routes; // 1
    mapping(string => uint256) private triples; // 2
    mapping(bytes => mapping(address => uint256)) private nested; // 3
    mapping(uint8 => mapping(string => uint256)) private inner; // 4

    function setRoute(address a, address b, uint256 c) external { routes[abi.encodePacked(a, b, c)] = plain; }
    function setTriple(uint256 a, uint256 b, uint256 c) external { triples[string(abi.encode(a, b, c))] = 1; }
    function setNested(uint256 a, uint256 b) external { nested[abi.encodePacked(a, b, a, uint8(7))][msg.sender] = 1; }
    function getInner(uint8 a, uint256 b) external view returns (uint256) {
        return inner[a][string(abi.encode(b, b, b, b, b))];
    }
}

// The hashes are storage addresses, and 5 is the last word of most. None belongs to a mapping.
contract LongAddressProbe {
    uint256 private plain; // 0

    function write(bytes32 slot) private { assembly { sstore(slot, 1) } }
    function encoded(uint256 a, uint256 b, uint256 c) external { write(keccak256(abi.encode(a, b, c, uint256(5)))); }
    function behindText(uint256 a, uint256 b, uint256 c) external {
        write(keccak256(abi.encodePacked(abi.encode(a, b, c), uint256(5))));
    }
    function ofText(uint256 a, uint256 b) external { write(keccak256(abi.encode(a, b, a, b, uint256(5)))); }
    // The entry of a list in one hash table. The loop in front of it makes its address as unknown as that of a key,
    // but the length is a literal.
    function entry(uint256 a, uint256 b, uint256 c) external {
        bytes memory text = abi.encodePacked(abi.encode(a, b, c));
        bytes32 at;
        assembly {
            let p := mload(0x40)
            mstore(p, a)
            mstore(add(p, 0x20), mload(text))
            mstore(add(p, 0x40), 5)
            at := keccak256(p, 0x60)
        }
        write(at);
        plain = a;
    }
}
