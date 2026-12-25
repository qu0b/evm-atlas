// SPDX-License-Identifier: MIT
// Repo-owned source for the `storage` compiler matrix: an ERC-7201 namespace (solc >= 0.8.0).
pragma solidity >=0.8.0;

contract NamespaceProbe {
    /// @custom:storage-location erc7201:evm-atlas.probe
    struct Token {
        mapping(address => uint256) balances;
        mapping(address => mapping(address => uint256)) allowances;
        uint256 supply;
    }

    // keccak256(abi.encode(uint256(keccak256("evm-atlas.probe")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant LOCATION =
        0xb62e3887474a864943bf500f10890efc53525fb1b32e9a798f01952f9752a800;

    uint256 private plain; // 0

    function token() private pure returns (Token storage t) {
        assembly {
            t.slot := LOCATION
        }
    }

    function mint(address to, uint256 amount) external {
        Token storage t = token();
        t.supply += amount;
        t.balances[to] += amount;
        plain = amount;
    }

    function allowance(address from, address to) external view returns (uint256) {
        return token().allowances[from][to];
    }
}
