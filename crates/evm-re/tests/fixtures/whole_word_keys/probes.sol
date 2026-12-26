// SPDX-License-Identifier: MIT
// Repo-owned source for the `whole_word_keys` compiler matrix (solc 0.7.6 to 0.8.39).
pragma solidity >=0.7.6;
pragma abicoder v2;

contract WholeWordKeyProbe {
    struct Place { uint256 count; mapping(string => uint256) named; }
    uint256 private plain; // 0
    mapping(bytes => uint256) private pairs; // 1
    mapping(string => uint256) private named; // 2
    mapping(bytes => mapping(address => uint256)) private nested; // 3
    bytes32 private constant PLACE = 0x1234567890123456789012345678901234567890123456789012345678901233;

    function place() private pure returns (Place storage $) {
        assembly { $.slot := PLACE }
    }
    function setPair(uint256 a, uint256 b) external { pairs[abi.encode(a, b)] = plain; }
    function setNamed() external {
        named["a name with exactly sixty-four bytes, which are two whole words."] = block.number;
    }
    function setNested(uint256 a, uint256 b, uint256 c) external { nested[abi.encode(a, b, c)][msg.sender] = 1; }
    function setPlaced(string calldata name) external { place().named[name] = 1; }
}

// The hashes are storage addresses, and the last word of most is a constant. None belongs to a mapping.
contract EncodedAddressProbe {
    struct Three { uint256 a; uint256 b; uint256 c; }
    uint256 private plain; // 0
    bytes32 private constant ROLE = keccak256("a.role");

    function write(bytes32 slot) private { assembly { sstore(slot, 1) } }
    function encoded(uint256 a, uint256 b) external { write(keccak256(abi.encode(a, b, uint256(5)))); }
    function packed(uint256 a, uint256 b) external { write(keccak256(abi.encodePacked(a, b, uint256(5)))); }
    function withRole(uint256 a, uint256 b) external { write(keccak256(abi.encode(a, b, ROLE))); }
    function roleBehindText(string calldata a) external { write(keccak256(abi.encodePacked(a, ROLE))); }
    function prefixed(string calldata a) external { write(keccak256(abi.encodePacked("some prefix", a))); }
    function encodedStruct(uint256 a, uint256 b) external { write(keccak256(abi.encode(Three(a, b, 5)))); }
    function list(uint256 a) external {
        uint256[] memory x = new uint256[](3);
        (x[0], x[2]) = (a, 5);
        write(keccak256(abi.encodePacked(x)));
        plain = a;
    }
}
