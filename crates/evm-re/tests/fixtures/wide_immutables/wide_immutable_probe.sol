// SPDX-License-Identifier: MIT
// Repo-owned source for the `wide_immutables` compiler matrix (solc >= 0.8.5).
pragma solidity >=0.8.5;

/// Immutables that fill the first byte of their word. The code of one deployment does not show that another one may
/// take the other side of these conditions.
contract WideImmutableProbe {
    event Open(address who);
    event Listed(address who);

    uint256 public total;
    // As in OpenZeppelin's `EIP712`: a short name is an immutable, and a longer one is stored behind a marker.
    string private longName;
    mapping(address => uint256) public used;
    uint256 public opened;
    uint256 private pausedAt;
    bool private constant PAUSABLE = false;
    bytes32 private immutable shortName;
    bytes32 private immutable root;

    constructor(string memory text_, bytes32 listRoot) {
        bytes memory text = bytes(text_);
        if (text.length > 31) longName = text_;
        shortName = text.length > 31 ? bytes32(uint256(0xff)) : bytes32(text) | bytes32(text.length);
        root = listRoot;
    }

    function name() external view returns (string memory) {
        if (shortName != bytes32(uint256(0xff))) {
            return string(abi.encodePacked(shortName));
        }
        return longName;
    }

    // Anybody may come if the deployment has no list.
    function enter(bytes32 leaf) external {
        if (root == bytes32(0)) {
            opened += 1;
            emit Open(msg.sender);
        } else {
            require(leaf == root);
            used[msg.sender] += 1;
            emit Listed(msg.sender);
        }
        total += 1;
    }

    // Counterexample: no deployment can pause. Without an optimizer, the code is there and never runs.
    function pause() external {
        if (PAUSABLE) pausedAt = block.timestamp;
    }
}
