// SPDX-License-Identifier: MIT
pragma solidity >=0.5.0;
/// One loop that is reached again after it was left: the loop around it has a number of rounds that the code says
contract Two {
    uint256 last; mapping(uint256 => uint256) values; event Seen(uint256 a, uint256 b);
    function fixedAround(uint256 n) external pure returns (uint256 x) { for (uint256 k = 0; k < 3; k++) { for (uint256 i = 0; i < n; i++) x = (x % 1000) * 2 + i + k; } }
    function between(uint256 n) external returns (uint256 x) { for (uint256 k = 0; k < 3; k++) { for (uint256 i = 0; i < n; i++) x = (x % 1000) * 3 + i; emit Seen(k, x); values[k] = x; } last = x; }
    function shorter(uint256 n) external pure returns (uint256 x) { for (uint256 k = 0; k < 4; k++) { for (uint256 i = k; i < n; i++) { x = (x % 1000) + i * k; if (x > 700) return x; } n = n / 2; } }
    function byHand(uint256 n) external returns (uint256 x) { x = count(n); last = x; x = x + count(last) + count(x % 5); }
    function count(uint256 n) internal returns (uint256 x) { while (n > 1) { n = n / 3; x = x + 1; values[x] = n; } }
    function inLoop(uint256 n, uint256 m) external returns (uint256 x) { for (uint256 k = 0; k < m; k++) x = (x % 100) + count(n + k); }
    function twoSteps(uint256 n) external returns (uint256 x) { uint256 k = 0; while (true) { while (n > 9) n = n / 2; x = x + n; if (k == 2) break; k++; n = x + 40; last = k; } }
    function back(uint256 a, uint256 b) external pure returns (uint256 x) { uint256 k = 2; do { while (a < b) { a = a + 3; x++; } b = b + 5; k--; } while (k != 0); }
}
