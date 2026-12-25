// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity >=0.4.16;

/// Each function runs a tree of internal calls, so the code is small and the call stacks are many.
/// Only `settle` writes, at the bottom of its tree.
contract Nested {
    uint256 internal rate;
    uint256 internal last;

    function quote(uint256 x) external view returns (uint256) { return add(step(x), tree(x, 0)); }
    function estimate(uint256 x) external pure returns (uint256) { return add(step(x), tree(x, 1, 2)); }
    function settle(uint256 x) external returns (uint256) { return treeOf(x); }

    function add(uint256 a, uint256 b) internal pure returns (uint256) {
        uint256 c = a + b;
        require(c >= a);
        return c;
    }

    /// Plain numbers. Some of them are also the address of code that writes.
    function step(uint256 x) internal pure returns (uint256) {
        if (x > 1500) return 1420;
        if (x > 1361) return 1303;
        if (x > 1249) return 1187;
        if (x > 1123) return 1061;
        if (x > 1009) return 947;
        if (x > 883) return 821;
        if (x > 761) return 701;
        if (x > 641) return 587;
        if (x > 523) return 461;
        if (x > 401) return 347;
        return x;
    }

    function tree(uint256 x, uint256 k) internal view returns (uint256) { return add(v1(x, k), add(v1(k, x), v1(x, x))); }
    function v1(uint256 x, uint256 k) internal view returns (uint256) { return add(v2(x, k), add(v2(k, x), v2(x, x))); }
    function v2(uint256 x, uint256 k) internal view returns (uint256) { return add(v3(x, k), add(v3(k, x), v3(x, x))); }
    function v3(uint256 x, uint256 k) internal view returns (uint256) { return add(v4(x, k), add(v4(k, x), v4(x, x))); }
    function v4(uint256 x, uint256 k) internal view returns (uint256) { return add(x, k > 5 ? rate : add(k, 1)); }

    function tree(uint256 x, uint256 k, uint256 m) internal pure returns (uint256) { return add(p1(x, k), add(p1(k, m), p1(m, x))); }
    function p1(uint256 x, uint256 k) internal pure returns (uint256) { return add(p2(x, k), add(p2(k, x), p2(x, x))); }
    function p2(uint256 x, uint256 k) internal pure returns (uint256) { return add(p3(x, k), add(p3(k, x), p3(x, x))); }
    function p3(uint256 x, uint256 k) internal pure returns (uint256) { return add(p4(x, k), add(p4(k, x), p4(x, x))); }
    function p4(uint256 x, uint256 k) internal pure returns (uint256) { return add(x, k > 5 ? k : add(k, 1)); }

    function treeOf(uint256 x) internal returns (uint256) { return add(w1(x, 0), add(w1(0, x), w1(x, x))); }
    function w1(uint256 x, uint256 k) internal returns (uint256) { return add(w2(x, k), add(w2(k, x), w2(x, x))); }
    function w2(uint256 x, uint256 k) internal returns (uint256) { return add(w3(x, k), add(w3(k, x), w3(x, x))); }
    function w3(uint256 x, uint256 k) internal returns (uint256) { return add(w4(x, k), add(w4(k, x), w4(x, x))); }
    function w4(uint256 x, uint256 k) internal returns (uint256) {
        if (k > 5) last = x;
        return add(x, k);
    }
}
