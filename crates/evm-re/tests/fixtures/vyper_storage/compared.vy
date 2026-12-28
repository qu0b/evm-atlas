# pragma enable-decimals
# (0.3.10 does not know this pragma, so it got the file without the first line.)
# SPDX-License-Identifier: MIT OR Apache-2.0
# Every variable is compared by size. `no_...` has a type that the code does not show. It stays `uint256`.
small: uint8
signed: int128
wide: uint160
total: uint256
no_sign: int256
price: decimal
marks: HashMap[address, uint256]
points: HashMap[uint256, int24]

@external
def set_small(a: uint8):
    assert a > self.small
    self.small = a

@external
def set_signed(a: int128):
    if self.signed < a:
        self.signed = a

@external
def set_wide(a: uint160):
    assert self.wide <= a
    self.wide = a

@external
def set_total(a: uint256):
    assert self.total < a
    self.total = a

@external
def set_no_sign(a: int256):
    assert self.no_sign < a
    self.no_sign = a

@external
def set_price(a: decimal):
    assert self.price >= 0.0
    self.price = a

@external
def mark(limit: uint256):
    assert self.marks[msg.sender] < limit
    self.marks[msg.sender] = 1

@external
def point(n: uint256, a: int24):
    if self.points[n] > a:
        self.points[n] = a
