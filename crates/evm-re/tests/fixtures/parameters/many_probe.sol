// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// So many functions that the dispatcher fills the first 256 bytes, and no jump leads there.
contract ManyProbe {
    mapping(address => uint256) sums;

    function f0(uint8 a, address b, bool c, uint256 d) external { if (c) sums[b] += a + d + 0; }
    function f1(uint8 a, address b, bool c, uint256 d) external { if (c) sums[b] += a + d + 1; }
    function f2(uint8 a, address b, bool c, uint256 d) external { if (c) sums[b] += a + d + 2; }
    function f3(uint8 a, address b, bool c, uint256 d) external { if (c) sums[b] += a + d + 3; }
    function f4(uint8 a, address b, bool c, uint256 d) external { if (c) sums[b] += a + d + 4; }
    function f5(uint8 a, address b, bool c, uint256 d) external { if (c) sums[b] += a + d + 5; }
    function f6(uint8 a, address b, bool c, uint256 d) external { if (c) sums[b] += a + d + 6; }
    function f7(uint8 a, address b, bool c, uint256 d) external { if (c) sums[b] += a + d + 7; }
    function f8(uint8 a, address b, bool c, uint256 d) external { if (c) sums[b] += a + d + 8; }
    function f9(uint8 a, address b, bool c, uint256 d) external { if (c) sums[b] += a + d + 9; }
    function f10(uint8 a, address b, bool c, uint256 d) external { if (c) sums[b] += a + d + 10; }
    function f11(uint8 a, address b, bool c, uint256 d) external { if (c) sums[b] += a + d + 11; }
    function f12(uint8 a, address b, bool c, uint256 d) external { if (c) sums[b] += a + d + 12; }
    function f13(uint8 a, address b, bool c, uint256 d) external { if (c) sums[b] += a + d + 13; }
    function f14(uint8 a, address b, bool c, uint256 d) external { if (c) sums[b] += a + d + 14; }
    function f15(uint8 a, address b, bool c, uint256 d) external { if (c) sums[b] += a + d + 15; }
    function f16(uint8 a, address b, bool c, uint256 d) external { if (c) sums[b] += a + d + 16; }
    function f17(uint8 a, address b, bool c, uint256 d) external { if (c) sums[b] += a + d + 17; }
    function f18(uint8 a, address b, bool c, uint256 d) external { if (c) sums[b] += a + d + 18; }
    function f19(uint8 a, address b, bool c, uint256 d) external { if (c) sums[b] += a + d + 19; }
    function f20(uint8 a, address b, bool c, uint256 d) external { if (c) sums[b] += a + d + 20; }
    function f21(uint8 a, address b, bool c, uint256 d) external { if (c) sums[b] += a + d + 21; }
    function f22(uint8 a, address b, bool c, uint256 d) external { if (c) sums[b] += a + d + 22; }
    function f23(uint8 a, address b, bool c, uint256 d) external { if (c) sums[b] += a + d + 23; }
    function f24(uint8 a, address b, bool c, uint256 d) external { if (c) sums[b] += a + d + 24; }
    function f25(uint8 a, address b, bool c, uint256 d) external { if (c) sums[b] += a + d + 25; }
}
