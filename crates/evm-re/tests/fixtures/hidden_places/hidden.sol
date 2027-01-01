// SPDX-License-Identifier: MIT
pragma solidity >=0.7.6;
pragma abicoder v2;

/// Functions that do something else if the data of an argument lies at a place that no compiler chooses, and twins
/// that do not. Callers may put it anywhere behind the head: with bytes in between, in another order, or at one place
/// for two arguments.
contract Hidden {
    uint256 public done;
    address public owner;
    struct Order { uint256 id; bytes data; }

    /// As in contracts that hash the calldata as it is: the places have to be the usual ones.
    function strict(bytes calldata a, bytes calldata b) external {
        bool ok;
        assembly { ok := and(eq(a.offset, 0x64), eq(calldataload(4), 0x40)) }
        require(ok, "encoding");
        done = 1;
        b;
    }
    function moved(uint256[] calldata a) external returns (uint256) {
        uint256 at;
        assembly { at := a.offset }
        if (at != 0x44) owner = msg.sender;
        return 7;
    }
    /// Only far behind the head.
    function far(bytes calldata a) external returns (uint256) {
        uint256 at;
        assembly { at := a.offset }
        if (at > 5000) owner = msg.sender;
        return 7;
    }
    /// Not at a multiple of 32.
    function uneven(bytes calldata a) external returns (uint256) {
        uint256 at;
        assembly { at := a.offset }
        if (at % 32 != 4) owner = msg.sender;
        return 7;
    }
    /// In the head: with a place of 0, the word that says so is the length as well.
    function low(bytes calldata a) external returns (uint256) {
        uint256 at;
        assembly { at := a.offset }
        if (at == 0x24) owner = msg.sender;
        return 7;
    }
    function lower(bytes calldata a) external returns (uint256) {
        uint256 at;
        assembly { at := a.offset }
        if (at < 0x44) owner = msg.sender;
        return 7;
    }
    /// Two arguments that share their data.
    function shared(bytes calldata a, bytes calldata b) external returns (uint256) {
        bool same;
        assembly { same := eq(a.offset, b.offset) }
        if (same) owner = msg.sender;
        return 7;
    }
    /// Two places in one comparison, neither of which turns it alone.
    function added(bytes calldata a, bytes calldata b, uint256) external returns (uint256) {
        uint256 at;
        assembly { at := add(a.offset, b.offset) }
        if (at == 0x4000) owner = msg.sender;
        return 7;
    }
    /// The place of a member, which counts from the start of its struct.
    function inside(Order calldata a) external returns (uint256) {
        uint256 at;
        assembly { at := calldataload(add(a, 0x20)) }
        if (at != 0x40) owner = msg.sender;
        return 7;
    }

    function plain(bytes calldata, bytes calldata) external { done = 1; }
    function plainList(uint256[] calldata) external returns (uint256) { done = 2; return 7; }
    function plainOrder(Order calldata) external returns (uint256) { done = 3; return 7; }
    function plainMemory(bytes memory, string memory) external returns (uint256) { done = 4; return 7; }
}
