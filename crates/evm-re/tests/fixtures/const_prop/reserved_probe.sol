// SPDX-License-Identifier: MIT
// Repo-owned source for the `cfa_const_prop` compiler matrix: more variables than the stack has room for,
// so via-IR moves some to memory in front of the heap, and a loop that writes at computed addresses.
pragma solidity ^0.8.13;
contract ReservedProbe {
    error Refused(uint256 sum);
    event Done(uint256 sum);
    uint256 total;
    function run(uint256 a, uint256 b, uint256 c, uint256 d, uint256[] calldata xs) external {
        uint256 e = a ^ b; uint256 f = b ^ c; uint256 g = c ^ d; uint256 h = a & c;
        uint256 i = b & d; uint256 j = a | d; uint256 k = b | c; uint256 l = a * 3;
        uint256 m = b * 5; uint256 n = c * 7; uint256 o = d * 9; uint256 p = total;
        bytes memory copy = new bytes(xs.length);
        for (uint256 q; q < xs.length; ++q) {
            e ^= xs[q] + f; f ^= e + g; g ^= f + h; h ^= g + i; i ^= h + j; j ^= i + k;
            k ^= j + l; l ^= k + m; m ^= l + n; n ^= m + o; o ^= n + p; p ^= o + a;
            a ^= p + b; b ^= a + c; c ^= b + d; d ^= c + e;
            assembly ("memory-safe") { mstore8(add(add(copy, 0x20), q), e) }
        }
        uint256 sum = e ^ f ^ g ^ h ^ i ^ j ^ k ^ l ^ m ^ n ^ o ^ p ^ a ^ b ^ c ^ d ^ uint256(keccak256(copy));
        if (sum == 0) revert Refused(sum);
        total = sum;
        emit Done(sum);
    }
}
