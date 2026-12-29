// SPDX-License-Identifier: MIT
pragma solidity >=0.5.0;

interface Other {
    function number(uint256 at) external view returns (uint256);
}

/// Loops whose number of rounds only a call shows.
contract Loops {
    uint256[] list;
    address[] people;
    mapping(address => uint256) balances;
    mapping(address => address) next;
    uint256 total;
    uint256 limit;
    Other other;

    event Seen(uint256 at, uint256 value);

    /// Nothing but numbers.
    function root(uint256 x) external pure returns (uint256 y) {
        uint256 z = x / 2 + 1;
        y = x;
        while (z < y) {
            y = z;
            z = (x / z + z) / 2;
        }
    }

    function digits(uint256 value) external pure returns (uint256 count) {
        while (value != 0) {
            count++;
            value /= 10;
        }
    }

    /// Two variables that change places.
    function divisor(uint256 a, uint256 b) external pure returns (uint256) {
        while (b != 0) (a, b) = (b, a % b);
        return a;
    }

    /// What is in storage.
    function sum() external view returns (uint256 found) {
        for (uint256 i = 0; i < list.length; i++) found += list[i];
    }

    /// Leaves from the middle.
    function has(address who) external view returns (bool) {
        for (uint256 i = 0; i < people.length; i++) {
            if (people[i] == who) return true;
        }
        return false;
    }

    /// Goes on behind the loop.
    function place(address who) external view returns (uint256) {
        uint256 at = 0;
        while (at < people.length && people[at] != who) at++;
        require(at < people.length, "nobody");
        return at + 1;
    }

    /// Follows a chain of addresses.
    function last(address from) external view returns (address) {
        while (next[from] != address(0)) from = next[from];
        return from;
    }

    /// Each round writes, and the next one reads it.
    function spread(uint256 amount) external {
        for (uint256 i = 0; i < people.length; i++) {
            balances[people[i]] += amount;
            total += amount;
        }
        limit = total;
    }

    /// The condition changes with what a round has written.
    function shrink(uint256 to) external {
        while (total > to) total = total / 2;
        emit Seen(to, total);
    }

    /// An event in each round, and a round that is left out.
    function announce(uint256 from, uint256 to) external {
        for (uint256 i = from; i < to; i++) {
            if (i == limit) continue;
            emit Seen(i, balances[msg.sender]);
        }
    }

    /// A check in each round.
    function check(uint256 count) external view returns (uint256 found) {
        for (uint256 i = 0; i < count; i++) {
            require(list[i] < limit, "large");
            if (list[i] > found) found = list[i];
        }
    }

    /// Two loops, one behind the other.
    function both(uint256 a, uint256 b) external pure returns (uint256 x) {
        while (a > 7) a = a / 3;
        x = a;
        while (b > 9) {
            b = b / 5;
            x = x + 1;
        }
    }

    /// A loop in a loop.
    function table(uint256 a, uint256 b) external pure returns (uint256 x) {
        for (uint256 i = 0; i < a; i++) {
            for (uint256 k = i; k < b; k++) x = x ^ (i * k);
        }
    }

    /// Another contract is asked in each round.
    function ask(uint256 count) external view returns (uint256 found) {
        for (uint256 i = 0; i < count; i++) found += other.number(i);
    }

    /// The loop of a function that is used twice.
    function halves(uint256 a, uint256 b) external pure returns (uint256) {
        return half(a) ^ half(b);
    }

    function half(uint256 x) internal pure returns (uint256 count) {
        while (x > 1) {
            x = x / 2;
            count = count + 1;
        }
    }
}
