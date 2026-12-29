# @version ^0.3.10
# SPDX-License-Identifier: MIT
# One key is the hash of two words, and the second one is 5. It looks like an element of a mapping of Solidity at slot 5.
# Slots: a 20, b 21, c 22, d 23. Vyper 0.4 calls it `abi_encode`.

FIVE: constant(uint256) = 5

pad: uint256[20]
a: HashMap[address, uint256]
b: HashMap[uint256, uint256]
c: HashMap[address, HashMap[address, uint256]]
d: HashMap[bytes32, uint256]

@external
def set_a(v: uint256):
    self.a[msg.sender] = v

@external
def set_b(k: uint256, v: uint256):
    self.b[k] = v

@external
def set_c(who: address, v: uint256):
    self.c[msg.sender][who] = v

@external
def set_d(k: uint256, v: uint256):
    self.d[keccak256(_abi_encode(k, FIVE))] = v
