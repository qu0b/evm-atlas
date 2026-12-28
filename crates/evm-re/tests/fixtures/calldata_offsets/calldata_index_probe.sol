// SPDX-License-Identifier: MIT
pragma solidity >=0.5.0 <0.9.0;

contract CalldataIndexProbe {
    uint256 public total;

    function pick(uint256[4] calldata amounts, uint256 at) external {
        total = amounts[at];
    }
}
