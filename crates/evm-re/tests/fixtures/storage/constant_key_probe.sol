// SPDX-License-Identifier: MIT
// Repo-owned source for the `storage` compiler matrix (solc 0.5.17 to 0.8.28).
// Declares the same variables as `constant_key_probe.vy`.
pragma solidity >=0.5.17;

contract ConstantKeyProbe {
    uint256 private plain; // 0
    uint256 private unusedValue; // 1
    mapping(uint256 => uint256) private fees; // 2
    mapping(bool => uint256) private flags; // 3
    mapping(uint256 => mapping(uint256 => uint256)) private nested; // 4
    mapping(string => uint256) private names; // 5
    mapping(address => uint256) private balances; // 6
    mapping(address => uint256) private unusedMapping; // 7

    function setFee(uint256 x) external {
        fees[1] = x;
    }

    function close(uint256 x) external {
        flags[false] = x;
    }

    function pair() external view returns (uint256) {
        return nested[7][1];
    }

    function rename(string calldata name, uint256 x) external {
        names[name] = x;
    }

    function credit(uint256 x) external {
        balances[msg.sender] = x;
        plain = x;
    }

    // Looks like the hash of a Vyper mapping at slot 1, but is not an address.
    function commitment(uint256 x) external pure returns (bytes32) {
        return keccak256(abi.encode(uint256(1), x));
    }
}
