// SPDX-License-Identifier: MIT
pragma solidity >=0.8.12;

/// Internal functions of every kind that matters for telling them apart: several arguments and results,
/// recursion, a loop at the start, choices between arguments, and calls that end the same way.
contract CallsProbe {
    uint256 public total;
    mapping(address => uint256) public balances;
    mapping(uint256 => mapping(uint256 => uint256)) public grid;

    error Limit(uint256 wanted, uint256 most);

    function divide(uint256 a, uint256 b) internal pure returns (uint256 quotient, uint256 rest) {
        if (b == 0) revert Limit(a, b);
        quotient = a / b;
        rest = a - quotient * b;
    }

    function power(uint256 base, uint256 n) internal returns (uint256) {
        if (n == 0) return 1;
        total += n;
        return mulmod(base, power(base, n - 1), 1000003);
    }

    function isEven(uint256 n) internal returns (bool) {
        total ^= n;
        return n == 0 ? true : isOdd(n - 1);
    }

    function isOdd(uint256 n) internal returns (bool) {
        total += 1;
        return n == 0 ? false : isEven(n - 1);
    }

    function countDown(uint256 n) internal returns (uint256 steps) {
        do {
            total -= n;
            steps++;
        } while (steps < n);
    }

    function move(address from, address to, uint256 amount) internal {
        uint256 available = balances[from];
        if (available < amount) revert Limit(amount, available);
        balances[from] = available - amount;
        balances[to] += amount;
    }

    function split(uint256 a, uint256 b) external returns (uint256, uint256) {
        (uint256 x, uint256 y) = divide(a, b);
        (uint256 z, uint256 w) = divide(b, a > 9 ? a : b);
        total = z;
        return (x + w, y);
    }

    function raise(uint256 base, uint256 n) external returns (uint256) {
        return power(base, n % 7) + power(n, base % 5);
    }

    function parity(uint256 n) external returns (bool) {
        return isEven(n % 9) && !isOdd(n % 4);
    }

    function count(uint256 n) external returns (uint256) {
        return countDown(n % 6) + countDown(2);
    }

    function transfer(address to, uint256 amount) external {
        move(msg.sender, to, amount);
    }

    function transferFrom(address from, address to, uint256 amount) external {
        move(from, to, amount);
    }

    function label(string calldata a, string calldata b) external pure returns (string memory) {
        return string.concat(a, "/", b);
    }
}
