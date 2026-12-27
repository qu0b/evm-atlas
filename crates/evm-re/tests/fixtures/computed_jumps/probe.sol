// SPDX-License-Identifier: MIT
pragma solidity >=0.5.0;

/// Internal function pointers: assembly may put any number in one, and the call then goes there.
contract ComputedJumps {
    address internal owner;
    uint256 internal total;

    function _seize() internal { owner = msg.sender; }
    function _total() internal view returns (uint256) { return total; }
    function _owner() internal view returns (uint256) { return uint256(uint160(owner)); }

    /// Whoever takes the owner's place has to pass this check.
    function set() external { require(msg.sender == owner, "no"); _seize(); }

    /// The compiler lets this be `view`. With the right `k` it runs `_seize`.
    function quote(uint256 k) external view returns (uint256) {
        function() internal view g;
        assembly { g := k }
        g();
        return total;
    }

    function hidden(uint256 k) external view returns (uint256) {
        function() internal view g;
        assembly { g := xor(k, 0x5a5a) }
        g();
        return total;
    }

    /// Pointers that the compiler wrote: only what they point to can run.
    function either(bool b) external view returns (uint256) {
        function() internal view returns (uint256) g = b ? _total : _owner;
        return g();
    }

    function plain() external view returns (uint256) { return total; }
}
