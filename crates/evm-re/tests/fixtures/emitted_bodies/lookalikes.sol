contract Lookalikes {
    address owner;
    bool paused;
    uint256 total;
    uint256 cap;
    uint8[] list;
    mapping(uint256 => uint256) amount;

    function set(address a, uint256 n, bool b) public { owner = a; total = n; cap = n + 1; paused = b; list.push(uint8(n)); amount[n] = n; }

    function isOdd() public view returns (bool) { return total % 2 == 1; }
    function isFar() public view returns (bool) { return total ^ 3 > cap; }
    function isOrigin() public view returns (bool) { return tx.origin == owner; }
    function hasFunds(address a) public view returns (bool) { return a.balance > 5; }
    function isLucky() public view returns (bool) { return blockhash(block.number - 1) > bytes32(uint256(7)); }
    function hasGas() public view returns (bool) { return gasleft() > 20000; }
    function writes(uint256 n) public returns (uint256) { if (n > 5) { total = n; } return cap; }
    function calls(address a) public returns (uint256) { if (a != owner) { a.call(""); } return cap; }
    function halfKnown(uint256 n) public view returns (uint256) { if (paused) { return total; } return total % (n | 1); }
    function counts(uint256 n) public view returns (uint256) { uint256 found = 0; for (uint256 i = 0; i < n; i++) { if (amount[i] == 7) found = i; } return found; }
    function manyWays(uint256 n) public view returns (uint256) {
        if (n == 10) return cap; if (n == 11) return total; if (n == 12) return cap; if (n == 13) return total;
        if (n == 14) return cap; if (n == 15) return total; if (n == 16) return cap; if (n == 17) return total;
        if (n == 18) return cap; if (n == 19) return total; if (n == 20) return cap; if (n == 21) return total;
        if (n == 22) return cap; if (n == 23) return total; if (n == 24) return cap; if (n == 25) return total;
        if (n == 26) return cap; return n;
    }
    function sizeOf() public view returns (uint256) { if (msg.data.length > 5) { return total; } return cap; }
    function unpadded(uint256 n) public view returns (uint256) {
        if (n == 1) { assembly { mstore(0, 0x08c379a000000000000000000000000000000000000000000000000000000000) mstore(4, 0x20) mstore(36, 2) mstore(68, 0x6e6f000000000000000000000000000000000000000000000000000000000000) revert(0, 70) } }
        return total;
    }
    function dirty(uint256 n) public view returns (uint256) {
        if (n == 1) { assembly { mstore(0, 0x08c379a000000000000000000000000000000000000000000000000000000000) mstore(4, 0x20) mstore(36, 2) mstore(68, 0x6e6f010000000000000000000000000000000000000000000000000000000000) revert(0, 100) } }
        return total;
    }
    function padded(uint256 n) public view returns (uint256) {
        if (n == 1) { assembly { mstore(0, 0x08c379a000000000000000000000000000000000000000000000000000000000) mstore(4, 0x20) mstore(36, 2) mstore(68, 0x6e6f000000000000000000000000000000000000000000000000000000000000) revert(0, 100) } }
        return total;
    }
}
