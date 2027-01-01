// SPDX-License-Identifier: MIT
// Repo-owned source for the `parameters` compiler matrix (solc 0.7.6 to 0.8.28).
// solc decodes the parameters of one function, and the source reads those of the others on its own, as a token with a
// second interface in its `fallback` does. What the decoder does shows nothing about them.
pragma solidity >=0.7.0 <0.9.0;

contract MixedProbe {
    uint256 private x;
    uint256 private y;

    function plain(uint256, uint8 b) external {
        x = b;
    }

    fallback() external payable {
        assembly {
            switch shr(224, calldataload(0))
            // owned(address): no decoder would leave the upper bits of a `uint256` out, or clear those of an `address`
            case 0xb1ab9317 {
                sstore(x.slot, and(calldataload(4), 0xffffffffffffffffffffffffffffffffffffffff))
                stop()
            }
            // masked(uint24)
            case 0x3e05e5fc {
                sstore(x.slot, and(calldataload(4), 0xffffff))
                stop()
            }
            // rejects(address): the source checks it like a decoder
            case 0xc91d624f {
                let a := calldataload(4)
                if iszero(eq(a, and(a, 0xffffffffffffffffffffffffffffffffffffffff))) { revert(0, 0) }
                sstore(x.slot, a)
                stop()
            }
            // sized(uint256): a check of the size as only the source writes it, then a number in the low bits, and
            // another one at the top
            case 0x04c63cf9 {
                if lt(calldatasize(), 36) { revert(0, 0) }
                sstore(x.slot, and(calldataload(4), 0xffffff))
                sstore(y.slot, shr(248, calldataload(4)))
                stop()
            }
            // sizedWhole(uint256)
            case 0xc2a43378 {
                if lt(calldatasize(), 36) { revert(0, 0) }
                sstore(x.slot, and(calldataload(4), 0xffffff))
                sstore(y.slot, calldataload(4))
                stop()
            }
            // second(address,uint256): the size shows that there is something in front
            case 0x6cdb32ec {
                if lt(calldatasize(), 68) { revert(0, 0) }
                sstore(x.slot, calldataload(36))
                stop()
            }
            // outer(uint256,address,uint256)
            case 0xed0578a8 {
                sstore(x.slot, calldataload(4))
                sstore(y.slot, calldataload(68))
                stop()
            }
        }
        revert();
    }
}
