// SPDX-License-Identifier: MIT
// Repo-owned source for the `shared_errors` compiler matrix (solc 0.8.17 to 0.8.39, via-IR).
pragma solidity ^0.8.13;

abstract contract Common {
    struct Place { string text; }
    int256 internal price;
    bool internal paused;
    uint256 internal immutable LIMIT = uint256(9);

    function place() internal pure returns (Place storage s) {
        bytes32 at = keccak256("a.place");
        assembly { s.slot := at }
    }
}

// Both functions encode the same error. With a short pipeline for the Yul optimizer, solc keeps one copy of that
// code, which returns to a different `revert` for each of them.
contract SharedErrorProbe is Common {
    error Shared(uint128, bool);

    function check(uint256 c, uint256 d, uint256 e) public view { if (d > 9) second(); else first(c, d, e); }
    function first(uint256 c, uint256 d, uint256 e) internal view {
        uint256 i = 0;
        while (i < c) {
            i++;
            if (d > 90) continue;
            if (bytes(place().text).length > 7) revert Shared(uint128(uint256(paused ? 1 : 0)), LIMIT > 7);
            if (e == 0) break;
        }
    }
    function second() internal view { if (paused) revert Shared(uint128(LIMIT), bytes(place().text).length > 7); }
}

interface Callee { function note(uint128, bool) external view; }

// The same with a call, whose selector is no error, in front of an error without arguments.
contract SharedCallProbe is Common {
    error Plain();

    function check(uint256 c, uint256 d, uint256 e) public view { if (d > 9) second(); else first(c, d, e); }
    function first(uint256 c, uint256 d, uint256 e) internal view {
        uint256 i = 0;
        while (i < c) {
            i++;
            if (d > 90) continue;
            if (bytes(place().text).length > 7) {
                Callee(msg.sender).note(uint128(uint256(paused ? 1 : 0)), LIMIT > 7);
                revert Plain();
            }
            if (e == 0) break;
        }
    }
    function second() internal view {
        if (!paused) return;
        Callee(msg.sender).note(uint128(LIMIT), bytes(place().text).length > 7);
        revert Plain();
    }
}
