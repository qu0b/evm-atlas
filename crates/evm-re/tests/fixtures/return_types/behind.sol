// Results that look like a text of 64 bytes as long as a list in them is empty.
contract Behind {
    struct Listed { uint256[] list; uint256 number; }
    Listed listed;
    address owner;
    address[] owners;

    function set(uint256 a) external { listed.list.push(a); listed.number = a; owner = msg.sender; owners.push(msg.sender); }

    function next(uint256) external view returns (address, Listed memory) { return (owner, listed); }
    function between(uint256) external view returns (uint256, address[] memory, bytes32) { return (64, owners, bytes32(uint256(96))); }
    function two(uint256 n) external view returns (uint256[] memory, Listed memory) { return (new uint256[](n), listed); }

    // This is one, and nothing lies behind it.
    function text(uint256 n) external view returns (uint256, string memory) {
        return (listed.number, n > 5 ? "a text that needs more than one word of memory" : "a text that needs more than one word, too");
    }
}
