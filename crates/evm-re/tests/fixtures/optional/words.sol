// SPDX-License-Identifier: MIT
pragma solidity >=0.8.0;

/// Calls that ask for a word in assembly, and look at how much came back.
contract Words {
    address token;
    uint256 count;
    error Failed(address token);

    /// As Solmate's SafeTransferLib.
    function send(address to, uint256 a) external {
        address t = token; bool ok;
        assembly {
            let m := mload(0x40)
            mstore(m, 0xa9059cbb00000000000000000000000000000000000000000000000000000000)
            mstore(add(m, 4), and(to, 0xffffffffffffffffffffffffffffffffffffffff)) mstore(add(m, 36), a)
            ok := and(or(and(eq(mload(0), 1), gt(returndatasize(), 31)), iszero(returndatasize())), call(gas(), t, 0, m, 68, 0, 32))
        }
        require(ok, "TRANSFER_FAILED"); count = a;
    }
    /// As OpenZeppelin's SafeERC20 since 5.1.
    function pay(address to, uint256 a) external {
        address t = token; bytes memory data = abi.encodeWithSignature("transfer(address,uint256)", to, a); uint256 size; uint256 value;
        assembly {
            let ok := call(gas(), t, 0, add(data, 0x20), mload(data), 0, 0x20)
            if iszero(ok) { let p := mload(0x40) returndatacopy(p, 0, returndatasize()) revert(p, returndatasize()) }
            size := returndatasize() value := mload(0)
        }
        if (size == 0 ? t.code.length == 0 : value != 1) revert Failed(t);
    }
    /// Without an answer, the word is what was there before.
    function old(address t) external returns (uint256 r) { assembly { mstore(0, 7) if iszero(call(gas(), t, 0, 0, 0, 0, 32)) { revert(0, 0) } r := mload(0) } }
    /// The same if the answer is too short.
    function part(address t) external returns (uint256 r) { assembly { mstore(0, 7) if iszero(call(gas(), t, 0, 0, 0, 0, 32)) { revert(0, 0) } if returndatasize() { r := mload(0) } } }
    /// The size itself.
    function size(address t) external returns (uint256 r) { assembly { if iszero(call(gas(), t, 0, 0, 0, 0, 32)) { revert(0, 0) } r := returndatasize() } }
    /// One size of many.
    function exact(address t) external { bool ok; assembly { ok := call(gas(), t, 0, 0, 0, 0, 32) if eq(returndatasize(), 96) { ok := 0 } } require(ok); count = 1; }
    /// Here the size is read before the call, as arguments are computed from the last to the first. Nothing was returned then.
    function early(address t) external { bool ok; assembly { ok := and(call(gas(), t, 0, 0, 0, 0, 32), iszero(eq(returndatasize(), 96))) } require(ok); count = 1; }
    /// The second word of an answer that may have none.
    function second(address t) external returns (uint256 r) { assembly { if iszero(call(gas(), t, 0, 0, 0, 0, 32)) { revert(0, 0) } if gt(returndatasize(), 31) { returndatacopy(0, 0, returndatasize()) r := mload(32) } } }
    /// The last byte of a short answer is the one that was there.
    function last(address t) external returns (uint256 r) { assembly { mstore(0, 7) if iszero(call(gas(), t, 0, 0, 0, 0, 32)) { revert(0, 0) } if lt(returndatasize(), 32) { r := and(mload(0), 0xff) } } }
    /// Without a call that succeeds, the word is the first one of the failure.
    function failed(address t) external returns (uint256 r) { assembly { if iszero(call(gas(), t, 0, 0, 0, 0, 32)) { if gt(returndatasize(), 31) { r := mload(0) } } } }
}
