# @version ^0.3.10
# SPDX-License-Identifier: MIT
# The outer key of `d` is a constant in each round, so the hash of the inner key has no address that is known.
# Slots: a 20, b 21, c 22, d 23.

pad: uint256[20]
a: HashMap[address, uint256]
b: HashMap[uint256, uint256]
c: HashMap[address, HashMap[address, uint256]]
d: HashMap[uint256, HashMap[address, uint256]]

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
def add_d(who: address, v: uint256):
    for i in range(3):
        self.d[i][who] += v
