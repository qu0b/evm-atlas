# @version ^0.3.10
# SPDX-License-Identifier: MIT
# Each mapping only gets keys from a loop, here of three rounds. Slots: a 20, b 21, c 22, d 23, so no key is one.
# Vyper 0.4 wants `for i: uint256 in range(3)`.

pad: uint256[20]
a: HashMap[uint256, uint256]
b: HashMap[uint256, uint256]
c: HashMap[uint256, uint256]
d: HashMap[uint256, uint256]

@external
def fill_a(v: uint256):
    for i in range(3):
        self.a[i] = v

@external
def fill_b(v: uint256):
    for i in range(3):
        self.b[i] = v

@external
def fill_c(v: uint256):
    for i in range(3):
        self.c[i] = v

@external
def fill_d(v: uint256):
    for i in range(3):
        self.d[i] = v
