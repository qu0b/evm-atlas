// SPDX-License-Identifier: MIT
pragma solidity >=0.5.17;

interface Other { function number() external view returns (uint256); }

/// Functions that store an address where it is already, next to a flag in the same slot. Nothing changes, but a
/// `STATICCALL` fails there. solc removes no such write from this code.
contract Unchanged {
    uint256 count;
    address owner;
    bool paused;
    event Seen(uint256 number);

    // Where the code has failed, a body without that write would return, revert with a text, or ask.
    function keeps() external returns (uint256) { address o = owner; owner = o; return 5; }
    function refuses(uint256 a) external { address o = owner; owner = o; require(a > 5, "too low"); count = a; }
    function sometimes(uint256 a) external { address o = owner; owner = o; if (a > 5) count = a; }
    function asks(address a) external { address o = owner; owner = o; count = Other(a).number(); }

    // In these, something else fails as well before anything can be seen.
    function counts(uint256 a) external { address o = owner; owner = o; count = a; }
    function tells(uint256 a) external { address o = owner; owner = o; emit Seen(a); }
    function countsFirst(uint256 a) external returns (uint256) { count = a; address o = owner; owner = o; return 5; }
    function either(uint256 a) external { address o = owner; owner = o; if (a > 5) count = a; else emit Seen(a); }
}
