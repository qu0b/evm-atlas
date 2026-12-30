// SPDX-License-Identifier: MIT
/// Functions that look at who has signed something. The last two ask the contract at address 1 by themselves: with a
/// `v` that can be more than a byte, and with a word for the answer that is not zero before.
contract Signers {
    mapping(address => uint256) used;
    address owner;
    uint256 count;

    function signer(bytes32 hash, uint8 v, bytes32 r, bytes32 s) public pure returns (address) { return ecrecover(hash, v, r, s); }
    function isSigner(bytes32 hash, uint8 v, bytes32 r, bytes32 s, address who) public pure returns (bool) { return ecrecover(hash, v, r, s) == who; }
    function use(bytes32 hash, uint8 v, bytes32 r, bytes32 s) public { address who = ecrecover(hash, v, r, s); require(who != address(0)); used[who] = 1; }
    function own(bytes32 hash, uint8 v, bytes32 r, bytes32 s) public { require(ecrecover(hash, v, r, s) == owner); count = 7; }
    function wide(bytes32 hash, uint256 v, bytes32 r, bytes32 s) public view returns (address who) {
        assembly {
            let p := mload(0x40)
            mstore(p, hash) mstore(add(p, 32), v) mstore(add(p, 64), r) mstore(add(p, 96), s) mstore(0, 0)
            if iszero(staticcall(30000, 1, p, 128, 0, 32)) { revert(0, 0) }
            who := mload(0)
        }
    }
    function left(bytes32 hash, uint8 v, bytes32 r, bytes32 s) public view returns (address who) {
        assembly {
            let p := mload(0x40)
            mstore(p, hash) mstore(add(p, 32), and(v, 0xff)) mstore(add(p, 64), r) mstore(add(p, 96), s) mstore(0, 5)
            if iszero(staticcall(30000, 1, p, 128, 0, 32)) { revert(0, 0) }
            who := mload(0)
        }
    }
}
