// SPDX-License-Identifier: MIT OR Apache-2.0
// Written for these tests. `matrix.txt` has its runtime code from several compilers.
library Checked {
    function add(uint256 a, uint256 b) internal pure returns (uint256 c) {
        c = a + b;
        require(c >= a, "overflow");
    }
}

contract Vault {
    using Checked for uint256;

    mapping(address => uint256) public balance;
    address public owner;
    bool public paused;
    uint8 public fee;

    event Deposit(address indexed from, uint256 amount);
    event Paused(bool value);

    constructor() public {
        owner = msg.sender;
    }

    function deposit() external payable {
        require(!paused, "paused");
        balance[msg.sender] = balance[msg.sender].add(msg.value);
        emit Deposit(msg.sender, msg.value);
    }

    function move(address to, uint256 amount) external returns (bool) {
        require(!paused);
        require(balance[msg.sender] >= amount, "low");
        balance[msg.sender] -= amount;
        balance[to] = balance[to].add(amount);
        return true;
    }

    function pause(bool value) external {
        require(msg.sender == owner);
        if (value != paused) {
            paused = value;
            emit Paused(value);
        }
    }

    function setFee(uint8 value) external {
        require(msg.sender == owner && value <= 100);
        fee = value;
    }

    function clamp(int256 x) external pure returns (int256) {
        if (x < -5) return -5;
        return x > 100 ? int256(100) : x;
    }

    function total(uint256 n) external pure returns (uint256 sum) {
        for (uint256 i = 0; i < n; i++) sum += i * 3;
    }
}
