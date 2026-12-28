contract Failing {
    error Unauthorized();
    error NotFound(uint256 id);
    error Refused(address who, uint64 have, bytes4 tag, bool isPaused);
    error Reason(string text);
    error Unlisted(uint256 id);
    error Holder(address who);

    address owner;
    bool paused;
    uint64 limit;
    uint256 total;
    mapping(uint256 => address) holder;

    function set(address a, uint256 n, bool b) external { owner = a; total = n; limit = uint64(n); paused = b; holder[n] = a; }

    function onlyOwner() external view returns (uint256) { if (msg.sender != owner) revert Unauthorized(); return total; }
    function holderOf(uint256 id) external view returns (address) { address a = holder[id]; if (a == address(0)) revert NotFound(id); return a; }
    function details(address a) external view returns (uint256) { if (a == owner) revert Refused(a, limit, 0x12345678, paused); return total; }
    function closed(uint256) external pure returns (uint256) { revert Unauthorized(); }
    function never(uint256 n) external pure { if (n == 7) revert Unauthorized(); revert NotFound(n); }
    function check(address a) external view { if (a != owner) revert Unauthorized(); }
    function many(uint256 n) external view returns (address, bool, uint64, uint256, uint256, uint256) { if (n > total) revert NotFound(n); return (owner, paused, limit, total, n, 3); }
    function nothing() external pure {}

    function reason() external pure returns (uint256) { revert Reason("no"); }
    function triple(uint256 n) external view returns (uint256) { if (n < total) revert NotFound(n ^ 3); return total; }
    function unlisted(uint256 n) external view returns (uint256) { if (n < total) revert Unlisted(n); return total; }
    function cutOff(uint256 n) external view returns (uint256) {
        if (n == 3) revert NotFound(n);
        if (n == 1) { assembly { mstore(0, shl(224, 0xc80a970c)) mstore(4, n) revert(0, 35) } }
        return total;
    }
    function tooLong(uint256 n) external view returns (uint256) {
        if (n == 3) revert NotFound(n);
        if (n == 1) { assembly { mstore(0, shl(224, 0xc80a970c)) mstore(4, n) mstore(36, 0) revert(0, 68) } }
        return total;
    }
    function dirty(uint256 n) external view returns (uint256) {
        if (n == 3) revert Holder(owner);
        if (n == 1) { assembly { mstore(0, shl(224, 0x66743038)) mstore(4, shl(200, 1)) revert(0, 36) } }
        return total;
    }
}
