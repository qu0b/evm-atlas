// SPDX-License-Identifier: MIT
// Repo-owned source for the `cfa_const_prop` compiler matrix. A contract without functions has no
// dispatcher, so via-IR stores the pointer to free memory once, behind the array that the fallback
// function allocates first. The array looks like memory reserved for variables, but an index reaches it.
pragma solidity ^0.8.13;

contract FallbackProbe {
    event Kept(uint256 value);
    event Replaced(uint256 value);

    fallback() external payable {
        uint256[4] memory values = [uint256(1), 2, 3, 4];
        assembly ("memory-safe") {
            mstore(add(values, mul(mod(callvalue(), 3), 0x20)), 7)
        }
        if (values[0] == 1) emit Kept(msg.value);
        else emit Replaced(msg.value);
    }
}
