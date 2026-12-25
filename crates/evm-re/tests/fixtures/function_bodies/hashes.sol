// SPDX-License-Identifier: MIT
pragma solidity >=0.4.22 <0.9.0;

// `sha256` and `ripemd160` call a precompile whose address legacy solc pushes several blocks before
// the call. Every function has the strictest mutability that solc accepts.
contract Hashes {
    uint256 stored;

    function sha(uint256 a) public pure returns (bytes32) {
        return sha256(abi.encode(a));
    }

    function ripemd(uint256 a, uint256 b) public pure returns (bytes20) {
        return ripemd160(abi.encode(a, b));
    }

    // The arguments are copied in a loop, and the call itself runs in one.
    function chain(bytes memory data, uint256 rounds) public pure returns (bytes32 result) {
        for (uint256 i = 0; i < rounds; i++) result = sha256(abi.encodePacked(result, data));
    }

    function twice(uint256 a) public pure returns (bytes32) {
        return keccak256(abi.encode(sha(a), ripemd(a, a)));
    }

    function shaOfStored() public view returns (bytes32) {
        return sha256(abi.encode(stored));
    }

    function keep(uint256 a) public returns (bytes32 result) {
        result = sha256(abi.encode(a));
        stored = uint256(result);
    }
}
