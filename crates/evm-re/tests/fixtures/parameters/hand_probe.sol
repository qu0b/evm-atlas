// SPDX-License-Identifier: MIT
// Repo-owned source for the `parameters` compiler matrix (solc 0.7.6 to 0.8.28).
// The source reads the calldata on its own, so no decoder has loaded an argument before. Each load of it counts, and
// not only the first one, which shows 24 bits here.
pragma solidity >=0.7.0 <0.9.0;

contract HandProbe {
    uint256 private x;
    uint256 private y;

    fallback() external payable {
        assembly {
            switch shr(224, calldataload(0))
            // packed(uint256): a number in the low bits, and another one at the top
            case 0x977eca9c {
                sstore(x.slot, and(calldataload(4), 0xffffff))
                sstore(y.slot, shr(248, calldataload(4)))
                stop()
            }
            // flagged(uint256): a number and a flag
            case 0xa370c668 {
                sstore(x.slot, and(calldataload(4), 0xffffff))
                sstore(y.slot, and(1, shr(247, calldataload(4))))
                stop()
            }
            // leading(uint256)
            case 0x3ce23483 {
                sstore(x.slot, and(calldataload(4), 0xffffff))
                sstore(y.slot, byte(0, calldataload(4)))
                stop()
            }
            // negative(uint256)
            case 0x724bd8e3 {
                sstore(x.slot, and(calldataload(4), 0xffffff))
                sstore(y.slot, slt(calldataload(4), 0))
                stop()
            }
            // fields(uint256)
            case 0x19137856 {
                sstore(x.slot, and(calldataload(4), 0xffffff))
                sstore(y.slot, and(shr(24, calldataload(4)), 0xffffff))
                stop()
            }
            // whole(uint256)
            case 0x79863e84 {
                sstore(x.slot, and(calldataload(4), 0xffffff))
                sstore(y.slot, calldataload(4))
                stop()
            }
            // masked(uint24): only these bits are used
            case 0x3e05e5fc {
                sstore(x.slot, and(calldataload(4), 0xffffff))
                stop()
            }
            // owned(address)
            case 0xb1ab9317 {
                sstore(x.slot, and(calldataload(4), 0xffffffffffffffffffffffffffffffffffffffff))
                stop()
            }
        }
        revert();
    }
}
