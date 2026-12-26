// SPDX-License-Identifier: MIT
// Compiled with solc 0.6.12 and 0.8.28.
pragma solidity >=0.6.0;

// solc searches for the selector in halves here, and the two selectors that the fallback tests are in
// different ones.
contract Halves {
    uint256 a;
    uint256 b;
    function f1(uint256 x) external { a = x; }
    function f2() external view returns (uint256) { return a; }
    function f3(uint256 x) external { b = x; }
    function f4() external view returns (uint256) { return b; }
    function f5(uint256 x) external { a = b + x; }
    function f6() external view returns (uint256) { return a ^ b; }
    function f7() external payable { a = msg.value; }
    fallback() external payable {
        if (msg.sig == 0x11111111 || msg.sig == 0xe1111111) {
            require(msg.value == 0);
            assembly {
                mstore(0, sload(1))
                return(0, 32)
            }
        }
        revert();
    }
}
