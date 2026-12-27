// SPDX-License-Identifier: MIT
// Repo-owned source for the `storage` compiler matrix (solc 0.4.26 to 0.8.28).
pragma solidity >=0.4.26;

library Sets {
    struct Set {
        bytes32[] items;
        mapping(bytes32 => uint256) index;
    }

    function add(Set storage set, bytes32 item) internal returns (bool) {
        if (set.index[item] != 0) return false;
        set.items.push(item);
        set.index[item] = set.items.length;
        return true;
    }
}

contract StorageProbe {
    using Sets for Sets.Set;

    struct Account {
        uint256 nonce;
        mapping(uint256 => uint256) spent;
        uint256[] history;
    }

    struct Point {
        uint256 x;
        uint256 y;
    }

    // Public, so the key is in the code: solc may only leave the hash of `roles[ROLE]` elsewhere, and
    // that cannot be traced back to slot 7 without the key.
    bytes32 public constant ROLE = keccak256("ROLE");

    address private owner; // 0, packed with `paused`
    bool private paused;
    uint256 private lastSeen; // 1, only written
    mapping(address => uint256) private balances; // 2
    mapping(address => mapping(address => uint256)) private allowances; // 3
    mapping(address => Account) private accounts; // 4
    Point[] private points; // 5, only read
    string private label; // 6
    mapping(bytes32 => mapping(address => bool)) private roles; // 7
    Sets.Set private first; // 8, 9
    Sets.Set private second; // 10, 11
    uint256 private unusedValue; // 12
    mapping(address => uint256) private unusedMapping; // 13

    function pause(bool value) external {
        require(msg.sender == owner);
        paused = value;
        lastSeen = block.number;
    }

    function transferFrom(address from, address to, uint256 amount) external {
        require(allowances[from][msg.sender] >= amount && balances[from] >= amount);
        allowances[from][msg.sender] -= amount;
        balances[from] -= amount;
        balances[to] += amount;
    }

    function spend(uint256 day, uint256 amount) external returns (uint256) {
        Account storage account = accounts[msg.sender];
        account.spent[day] += amount;
        account.history.push(amount);
        return account.nonce++;
    }

    function point(uint256 i) external view returns (uint256, uint256) {
        return (points[i].x, points[i].y);
    }

    function rename(string memory value) public returns (bytes32) {
        bytes32 old = keccak256(bytes(label));
        label = value;
        return old;
    }

    function grant(address who) external {
        require(roles[ROLE][msg.sender]);
        roles[ROLE][who] = true;
    }

    function hasRole(bytes32 role, address who) external view returns (bool) {
        return roles[role][who];
    }

    function register(bytes32 item) external returns (bool) {
        return first.add(item) && second.add(item);
    }

    // Hashes laid out like a mapping slot and an array slot, but never used as storage addresses.
    function lookalike(uint256 key) external pure returns (bytes32, bytes32) {
        return (keccak256(abi.encode(key, uint256(77))), keccak256(abi.encode(uint256(78))));
    }
}
