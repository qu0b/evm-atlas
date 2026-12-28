// SPDX-License-Identifier: MIT
// Repo-owned source for the `storage` compiler matrix (solc 0.4.26 to 0.8.28).
pragma solidity >=0.4.26;

contract StringKeyProbe {
    uint256 private plain; // 0
    mapping(string => address) private owners; // 1
    mapping(bytes => mapping(string => uint256)) private nested; // 2
    mapping(address => mapping(string => uint256)) private scores; // 3
    mapping(string => mapping(address => bool)) public members; // 4
    mapping(string => uint256[]) private lists; // 5

    function register(string memory name, address who) public {
        require(owners[name] == address(0));
        owners[name] = who;
    }

    function literalKey() public view returns (address) {
        return owners["DAI"];
    }

    function put(bytes memory outer, string memory inner, uint256 value) public {
        nested[outer][inner] = value;
    }

    function score(string memory name) public returns (uint256) {
        return scores[msg.sender][name]++;
    }

    function item(string memory name, uint256 i) public view returns (uint256) {
        return lists[name][i] + plain;
    }

    // The hash of a string is a storage address here, but no slot is part of it.
    function unstructured(string memory name) public view returns (uint256 value) {
        bytes32 position = keccak256(bytes(name));
        assembly {
            value := sload(position)
        }
    }
}
