// SPDX-License-Identifier: MIT
pragma solidity >=0.5.17;

interface Token {
    function balanceOf(address who) external view returns (uint256);
}

/// Functions whose ways meet again behind a condition. `joined.txt` has the runtimes.
contract Joined {
    address owner;
    address admin;
    uint256 value;
    uint256 total;
    mapping(address => uint256) balances;
    mapping(address => mapping(address => uint256)) allowed;
    mapping(address => bool) isFree;
    bool isOpen;
    uint256[8] counts;
    Token token;

    event Transfer(address indexed from, address indexed to, uint256 amount);
    event Set(uint256 value);

    // One way asks more than the other.
    function set(uint256 to) external {
        if (msg.sender != owner) {
            require(msg.sender == admin, "not allowed");
        }
        value = to;
        emit Set(to);
    }

    function move(address from, address to, uint256 amount) external returns (bool) {
        if (allowed[from][msg.sender] != uint256(-1 + int256(0))) {
            require(allowed[from][msg.sender] >= amount, "allowance");
            allowed[from][msg.sender] -= amount;
        }
        require(balances[from] >= amount, "balance");
        balances[from] -= amount;
        balances[to] += amount;
        emit Transfer(from, to, amount);
        return true;
    }

    // Both ways do something.
    function either(bool first, uint256 amount) external {
        if (first) {
            value = amount;
        } else {
            total = amount;
        }
        counts[0] += 1;
        emit Set(amount);
    }

    // 32 ways, five conditions.
    function flags(bool a, bool b, bool c, bool d, bool e, uint256 to) external {
        if (a) counts[1] = to;
        if (b) counts[2] = to;
        if (c) counts[3] = to;
        if (d) counts[4] = to;
        if (e) counts[5] = to;
        emit Set(to);
    }

    // The ends look alike, but each way has another word for them.
    function differs(bool first, uint256 amount) external returns (uint256) {
        uint256 left = amount;
        if (first) {
            left = amount / 2;
            total = left;
        }
        value = left;
        return left;
    }

    // What the end reads was changed on one way only.
    function reads(bool first, uint256 amount) external returns (uint256) {
        if (first) {
            value = amount;
        }
        total = value;
        emit Set(value);
        return value;
    }

    // Each way needs a value from before its own write.
    function swaps(bool first) external returns (uint256) {
        uint256 old;
        if (first) {
            old = value;
            value = total;
            total = old;
        } else {
            old = total;
            total = value;
            value = old;
        }
        emit Set(old);
        return old;
    }

    // Each way asks another contract, and the end needs the answer.
    function asks(bool first, address who) external returns (uint256 found) {
        if (first) {
            found = token.balanceOf(who);
        } else {
            found = token.balanceOf(address(this));
        }
        value = found;
        emit Set(found);
    }

    // Results with names, which are assigned.
    function many(bool first, uint256 a)
        external
        returns (uint256, uint256, uint256, uint256, uint256, uint256)
    {
        if (first) {
            value = a;
        }
        total = a;
        return (a, 1, 2, 3, 4, first ? 5 : 6);
    }

    // In a loop, where the ways meet at the next round.
    function count(uint256 to, uint256 limit) external returns (uint256 low, uint256 high) {
        for (uint256 i = 0; i < to; i++) {
            if (i < limit) {
                low += i;
            } else {
                high += i;
            }
        }
        value = low;
    }

    // A way that ends in the middle.
    function leaves(uint256 a) external returns (uint256) {
        if (a > 10) {
            if (a > 20) {
                return 3;
            }
            value = a;
        }
        total = a;
        return 1;
    }

    // Three ways, and two of them have the same end.
    function three(uint256 a) external returns (uint256) {
        if (a > 10) {
            value = a;
            counts[6] = a;
            return 1;
        }
        if (a > 5) {
            total = a;
            counts[6] = a;
            return 1;
        }
        return 2;
    }
}
