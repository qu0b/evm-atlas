# SPDX-License-Identifier: MIT
# Members of a struct in a struct, and the member behind it.
struct Inner:
    a: uint256
    b: address
    c: uint256
struct Outer:
    x: uint256
    inner: Inner
    y: uint256
m: HashMap[address, Outer]
@external
def set_b(k: address, v: address):
    self.m[k].inner.b = v
@external
def set_all(k: address, v: address):
    self.m[k].inner = Inner({a: 1, b: v, c: 3})
@external
def set_y(k: address, v: uint256):
    self.m[k].y = v
@external
@view
def get(k: address) -> uint256:
    i: Inner = self.m[k].inner
    return i.a + i.c
@external
def copy(k: address, o: address):
    self.m[k] = self.m[o]
