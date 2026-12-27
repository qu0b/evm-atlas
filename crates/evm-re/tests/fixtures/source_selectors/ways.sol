// SPDX-License-Identifier: MIT
// Compiled with solc 0.6.12, 0.8.13, and 0.8.28.
pragma solidity >=0.6.0;

// What a call does before the source tests its selector depends on the way it takes to get there.
contract Ways {
    uint256 a;
    uint256 b;
    event Seen();

    fallback() external payable {
        // Nothing was written yet, whatever comes later.
        if (msg.sig == 0x11111111) {
            require(msg.value == 0);
            answer();
        }
        // This way never gets to the tests below.
        if (a == 7) {
            emit Seen();
            revert();
        }
        if (msg.sig == 0x22222222) {
            require(msg.value == 0);
            answer();
        }
        // The shorter way writes nothing.
        if (a > 5) emit Seen();
        if (msg.sig == 0x33333333) {
            require(msg.value == 0);
            answer();
        }
        // The shorter way rejects value.
        if (a > 5) {
            if (b > 5) emit Seen();
        } else {
            require(msg.value == 0);
        }
        if (msg.sig == 0x44444444) answer();
        revert();
    }

    function answer() internal view {
        uint256 slot = b;
        assembly {
            mstore(0, slot)
            return(0, 32)
        }
    }
}
