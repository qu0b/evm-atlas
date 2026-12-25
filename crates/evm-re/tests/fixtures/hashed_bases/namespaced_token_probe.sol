// SPDX-License-Identifier: MIT
// Repo-owned source for the `hashed_bases` compiler matrix: an ERC-7201 struct whose base solc may move
// behind the code, because many functions use it (solc >= 0.8.0).
pragma solidity >=0.8.0;

contract NamespacedTokenProbe {
    /// @custom:storage-location erc7201:evm-atlas.token
    struct Token {
        mapping(address => uint256) balances; // 0
        uint256 supply; // 1
        address owner; // 2
        mapping(string => uint256) names; // 3
    }

    // keccak256(abi.encode(uint256(keccak256("evm-atlas.token")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant LOCATION =
        0xa4eaeac49c77630e5827f3bb24bb1f379fa994fa1c639b14dfc7e43d9e84d200;

    uint256 private plain; // 0

    function token() private pure returns (Token storage t) {
        assembly {
            t.slot := LOCATION
        }
    }

    function balance(address a) external view returns (uint256) {
        return token().balances[a];
    }

    function mint(address a, uint256 n) external {
        token().balances[a] += n;
        token().supply += n;
    }

    function burn(address a, uint256 n) external {
        token().balances[a] -= n;
        token().supply -= n;
    }

    function supply() external view returns (uint256) {
        return token().supply;
    }

    function owner() external view returns (address) {
        return token().owner;
    }

    function named(string calldata name) external view returns (uint256) {
        return token().names[name];
    }

    function touch() external {
        plain = block.number;
    }
}
