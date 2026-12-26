// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.0;

/// Each function checks something like solc does, but `x + y` or `x / y` in Solidity would do something else.
contract Lookalikes {
    uint256 public a;

    /// Fails with the number of another failure.
    function otherNumber(uint256 x, uint256 y) external pure returns (uint256 z) {
        assembly { z := add(x, y) if lt(z, x) { mstore(0, shl(224, 0x4e487b71)) mstore(4, 0x12) revert(0, 36) } }
    }
    /// Checks another sum than the one that it returns.
    function otherSum(uint256 x, uint256 y) external view returns (uint256 z) {
        assembly { z := add(x, y) if lt(add(x, sload(0)), x) { mstore(0, shl(224, 0x4e487b71)) mstore(4, 0x11) revert(0, 36) } }
    }
    /// Can fail in another way after the check and before the sum is used.
    function laterUse(uint256 x, uint256 y) external view returns (uint256 z) {
        assembly {
            z := add(x, y)
            if lt(z, x) { mstore(0, shl(224, 0x4e487b71)) mstore(4, 0x11) revert(0, 36) }
            if iszero(sload(0)) { revert(0, 0) }
        }
    }
    /// Uses the sum only sometimes.
    function rareUse(uint256 x, uint256 y) external view returns (uint256 z) {
        assembly {
            z := add(x, y)
            if lt(z, x) { mstore(0, shl(224, 0x4e487b71)) mstore(4, 0x11) revert(0, 36) }
            if iszero(sload(0)) { z := 7 }
        }
    }
    /// Checks the divisor first. solc computes the sum first.
    function otherOrder(uint256 x, uint256 y) external view returns (uint256 z) {
        assembly {
            if iszero(y) { mstore(0, shl(224, 0x4e487b71)) mstore(4, 0x12) revert(0, 36) }
            z := add(x, sload(0))
            if lt(z, x) { mstore(0, shl(224, 0x4e487b71)) mstore(4, 0x11) revert(0, 36) }
            z := div(z, y)
        }
    }
    /// The opposite check: fails unless the sum overflows.
    function opposite(uint256 x, uint256 y) external pure returns (uint256 z) {
        assembly { z := add(x, y) if iszero(lt(z, x)) { mstore(0, shl(224, 0x4e487b71)) mstore(4, 0x11) revert(0, 36) } }
    }
    /// Checks a sum that it does not use.
    function noUse(uint256 x, uint256 y) external view returns (uint256 z) {
        assembly { z := sload(0) if lt(add(x, y), x) { mstore(0, shl(224, 0x4e487b71)) mstore(4, 0x11) revert(0, 36) } }
    }
    /// Decides between two equal results, by something that no body says.
    function sameWays(uint256 x) external view returns (uint256 z) {
        assembly { z := sload(0) if gt(shl(8, x), 5) { mstore(0, z) return(0, 32) } }
    }
    /// Uses the sum in the second of two conditions, which Solidity only computes if the first is false.
    function secondUse(uint256 x, uint256 y) external view returns (bool z) {
        assembly {
            let s := add(x, y)
            if lt(s, x) { mstore(0, shl(224, 0x4e487b71)) mstore(4, 0x11) revert(0, 36) }
            z := or(iszero(sload(0)), gt(s, 5))
        }
    }
    /// Looks for zero in the factor that it does not divide by.
    function otherFactor(uint256 x, uint256 y) external pure returns (uint256 z) {
        assembly { z := mul(x, y) if iszero(or(iszero(y), eq(div(z, x), y))) { mstore(0, shl(224, 0x4e487b71)) mstore(4, 0x11) revert(0, 36) } }
    }
    /// No check at all, but both conditions are computed.
    function bothFlags(uint256 x) external view returns (bool z) { assembly { z := and(lt(x, sload(0)), gt(x, 9)) } }
    function notBoth(uint256 x) external view returns (bool z) { assembly { z := iszero(and(lt(x, sload(0)), gt(x, 9))) } }
    /// Would be computed with 8 bits if the operand kept its type.
    function narrow(uint8 x) external pure returns (uint256 z) { unchecked { z = uint256(x) * 200; } }
    /// Zero if `y` is zero, where Solidity fails.
    function zeroOrQuotient(uint256 x, uint256 y) external pure returns (uint256 z) {
        assembly { z := div(x, y) }
    }
    /// Fails for `x == 0`, too.
    function strictProduct(uint256 x, uint256 y) external pure returns (uint256 z) {
        assembly { z := mul(x, y) if iszero(eq(div(z, x), y)) { mstore(0, shl(224, 0x4e487b71)) mstore(4, 0x11) revert(0, 36) } }
    }
}
