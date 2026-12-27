// SPDX-License-Identifier: MIT
// Repo-owned source for the `revert_errors` compiler matrix (solc >= 0.4.22).
pragma solidity >=0.4.22;

// A condition chooses the selector, so no block that uses it knows which one it is.
contract ChosenProbe {
    uint256 private total;

    function take(uint256 v, bool all) external view {
        bytes4 id = bytes4(keccak256("TooMuch(uint256)"));
        if (all) id = bytes4(keccak256("NotAll(uint256)"));
        if (v < total) {
            bytes memory data = abi.encodeWithSelector(id, v);
            assembly {
                revert(add(data, 32), mload(data))
            }
        }
    }
}
