// SPDX-License-Identifier: MIT
// Repo-owned source for the `computed_namespaces` compiler matrix: structs at slots that the contract computes from
// hashes, and elements of variables that numbers are added to in the same way.
pragma solidity >=0.8.0;
contract Formula {
    // The formula of ERC-7201, as a constant and not as a literal.
    bytes32 private constant PLACE = keccak256(abi.encode(uint256(keccak256("example.main")) - 1)) & ~bytes32(uint256(0xff));
    struct Main { uint256 total; address owner; mapping(address => uint256) shares; uint256[] list; }
    function main_() private pure returns (Main storage s) { bytes32 p = PLACE; assembly { s.slot := p } }
    function total() external view returns (uint256) { return main_().total; }
    function owner() external view returns (address) { return main_().owner; }
    function shares(address a) external view returns (uint256) { return main_().shares[a]; }
    function list(uint256 i) external view returns (uint256) { return main_().list[i]; }
    function set(uint256 v, address a) external { Main storage s = main_(); s.total = v; s.owner = a; s.shares[a] = v; s.list.push(v); }
}
contract Derived {
    // A namespace per instance: a hash of two words, minus one, hashed again.
    uint256 private constant ID = 7;
    struct Main { uint256 total; address owner; mapping(address => uint256) shares; }
    function place(bytes32 name) private pure returns (bytes32) {
        bytes32 both = keccak256(abi.encode(ID, name));
        return keccak256(abi.encode(uint256(both) - 1)) & ~bytes32(uint256(0xff));
    }
    function main_() private pure returns (Main storage s) { bytes32 p = place(keccak256("derived.main")); assembly { s.slot := p } }
    function other_() private pure returns (Main storage s) { bytes32 p = place(keccak256("derived.other")); assembly { s.slot := p } }
    function total() external view returns (uint256) { return main_().total; }
    function owner() external view returns (address) { return other_().owner; }
    function shares(address a) external view returns (uint256) { return main_().shares[a]; }
    function set(uint256 v, address a) external { main_().total = v; Main storage s = other_(); s.owner = a; s.shares[a] = v; }
}
contract Encoded {
    bytes32 private constant PLACE = keccak256(abi.encode("encoded.main"));
    struct Main { uint256 total; mapping(address => uint256) shares; }
    function main_() private pure returns (Main storage s) { bytes32 p = PLACE; assembly { s.slot := p } }
    function total() external view returns (uint256) { return main_().total; }
    function shares(address a) external view returns (uint256) { return main_().shares[a]; }
    function set(uint256 v, address a) external { Main storage s = main_(); s.total = v; s.shares[a] = v; }
}
contract Elements {
    // Elements of real variables, and addresses that are computed from a hash of something unknown.
    uint256[] private list;
    mapping(uint256 => uint256) private values;
    mapping(address => uint256[]) private lists;
    uint256 private constant KEY = uint256(keccak256("elements.key"));
    function before(uint256 i) external view returns (uint256) { return list[i - 1]; }
    function last() external view returns (uint256) { return list[list.length - 1]; }
    function keyed() external view returns (uint256) { return values[KEY]; }
    function lastOf(address a) external view returns (uint256) { return lists[a][lists[a].length - 1]; }
    function masked(address a) external view returns (uint256 v) {
        bytes32 p = keccak256(abi.encode(a, uint256(77))) & ~bytes32(uint256(0xff));
        assembly { v := sload(p) }
    }
    function minusOne(address a) external view returns (uint256 v) {
        bytes32 p = bytes32(uint256(keccak256(abi.encode(a, uint256(78)))) - 1);
        assembly { v := sload(p) }
    }
}
