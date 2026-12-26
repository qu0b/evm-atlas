contract Words {
    uint256 total;
    uint64 small;
    address owner;
    bool paused;

    function set(uint256 n, address a) public { total = n; small = uint64(n); owner = a; paused = n > 1; }

    function decimals() public pure returns (uint8) { return 18; }
    function token() public pure returns (address) { return 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2; }
    function role() public pure returns (bytes32) { return bytes32(uint256(0)); }
    function tag() public pure returns (bytes4) { return 0x150b7a02; }
    function rate(uint256 n) public view returns (uint16) { if (n < total) { return 5; } return 300; }
    function widened() public view returns (uint256) { return small; }
    function both() public view returns (uint8, uint8) { if (paused) { return (1, 2); } return (3, 4); }
    function text() public pure returns (uint256, uint256, bytes32) { return (32, 2, "no"); }
    function odd() public view returns (uint256) { return total % 7; }
    function part() public pure returns (uint256) { assembly { mstore(0, 7) return(0, 31) } }
    function lengths(uint256 n) public view returns (uint256) { if (n == total) { assembly { mstore(0, 7) return(0, 0) } } return 9; }
}
