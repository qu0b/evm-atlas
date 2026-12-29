// SPDX-License-Identifier: MIT
pragma solidity >=0.5.0;

// While `n` runs, fourteen calls wait. Each of the six calls of `a` returns to a place of its own, which is the farthest one,
// and what follows it stores to a slot that is only known if that place is.
contract Chains {
    uint256 private total;
    uint256 private last;

    function run(uint256 x) external {
        total = a(x);
        total += a(x + 1);
        total += a(x + 2);
        total += a(x + 3);
        total += a(x + 4);
        total += a(x + 5);
    }

    function a(uint256 x) private returns (uint256) {
        return b(x) + 1;
    }

    function b(uint256 x) private returns (uint256) {
        return c(x) + 2;
    }

    function c(uint256 x) private returns (uint256) {
        return d(x) + 3;
    }

    function d(uint256 x) private returns (uint256) {
        return e(x) + 4;
    }

    function e(uint256 x) private returns (uint256) {
        return f(x) + 5;
    }

    function f(uint256 x) private returns (uint256) {
        return g(x) + 6;
    }

    function g(uint256 x) private returns (uint256) {
        return h(x) + 7;
    }

    function h(uint256 x) private returns (uint256) {
        return i(x) + 8;
    }

    function i(uint256 x) private returns (uint256) {
        return j(x) + 9;
    }

    function j(uint256 x) private returns (uint256) {
        return k(x) + 10;
    }

    function k(uint256 x) private returns (uint256) {
        return l(x) + 11;
    }

    function l(uint256 x) private returns (uint256) {
        return m(x) + 12;
    }

    function m(uint256 x) private returns (uint256) {
        return n(x) + 13;
    }

    function n(uint256 x) private returns (uint256) {
        last = x;
        return x;
    }
}
