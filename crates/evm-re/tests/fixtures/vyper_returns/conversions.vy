# SPDX-License-Identifier: MIT OR Apache-2.0
# Values that are converted to a narrower type. The check for that looks like the one of an argument, but only
# what it results in has the narrower type. Functions called `no_...` return a whole word next to such a check.
#
# Releases since 0.4.0 need `staticcall` in front of `Token(token)`, and `i: int128` in the loop. Those before
# 0.3.4 get the part above the last comment.
interface Token:
    def balanceOf(a: address) -> uint256: view
    def owner() -> address: view

small: public(int128)
other: public(int128)
total: public(uint256)
negative: public(int128)
moment: public(int128)
whole: public(uint256)
part: public(uint256)
given: public(int128)
who: public(address)
raw: public(uint256)
raw_cut: public(int128)
late: public(uint256)
late_cut: public(int128)
bounded: public(uint256)
answer: public(uint256)
answer_cut: public(int128)
added: public(uint256)
added_cut: public(int128)
last: public(address)
last_value: public(uint256)
counter: public(int128)

@external
def set_all(a: int128, b: int128, c: uint256):
    self.small = a
    self.other = b
    self.total = c

@external
def set_negative(a: int128):
    self.negative = -a

@external
def set_moment():
    self.moment = convert(block.timestamp, int128)

@external
def set_whole():
    self.moment = convert(block.timestamp, int128)
    self.whole = block.timestamp

@external
def set_part(a: uint256):
    self.part = (a + self.total) % 18446744073709551616

@external
def set_given(a: int128, b: address):
    self.given = a
    self.who = b

@external
def set_raw(a: uint256):
    self.raw = a
    self.raw_cut = convert(a, int128)

@external
def set_late(a: uint256):
    x: int128 = convert(a, int128)
    self.late_cut = x
    self.late = a

@external
def set_bounded(a: uint256):
    assert a < 1461501637330902918203684832716283019655932542976
    self.bounded = a

@external
def set_answer(token: address):
    x: uint256 = Token(token).balanceOf(self)
    self.answer = x
    self.answer_cut = convert(x, int128)

@external
def set_added(a: uint256):
    x: uint256 = self.total + a
    self.added = x
    self.added_cut = convert(x, int128)

@external
def set_last(a: uint256, b: address = msg.sender):
    self.last_value = a
    self.last = b

@external
def count():
    for i in range(5):
        self.counter = i

@external
@view
def minus() -> int128:
    return -self.small

@external
@view
def minus_sum() -> int128:
    return -(self.small + self.other)

@external
@view
def now_as_int() -> int128:
    return convert(block.timestamp, int128)

@external
@view
def hash_as_address() -> address:
    return convert(keccak256(convert(self.total, bytes32)), address)

@external
@view
def no_now() -> uint256:
    return block.timestamp

@external
def no_now_after() -> uint256:
    self.moment = convert(block.timestamp, int128)
    return block.timestamp

@external
@view
def no_pair() -> (uint256, int128):
    return block.timestamp, convert(block.timestamp, int128)

@external
@view
def no_other_pair() -> (int128, uint256):
    return convert(block.timestamp, int128), block.timestamp

@external
@view
def no_hash() -> bytes32:
    x: address = convert(keccak256(convert(self.total, bytes32)), address)
    assert x != msg.sender
    return keccak256(convert(self.total, bytes32))

@external
@view
def no_rest() -> uint256:
    return (self.total + self.whole) % 18446744073709551616

@external
@view
def no_difference(a: uint256) -> uint256:
    return a - self.total

@external
@view
def no_product(a: uint256) -> uint256:
    return a * self.total

@external
@view
def no_triple(a: uint256) -> uint256:
    return a * 3

@external
@view
def no_time_of_int() -> uint256:
    time: uint256 = block.timestamp
    x: int128 = convert(time, int128)
    assert x > 5
    return time

@external
@view
def no_limit() -> uint256:
    time: uint256 = block.timestamp
    assert time < 1461501637330902918203684832716283019655932542976
    return time

# Since 0.3.4:
short: public(uint64)
deadline: public(uint64)
wide: public(int256)
wide_cut: public(int128)
mixed: public(uint256)

@external
def set_short(a: uint64):
    self.short = a

@external
def set_deadline():
    self.deadline = convert(block.timestamp, uint64)

@external
def set_wide(a: int256):
    self.wide = a
    self.wide_cut = convert(a, int128)

@external
def set_mixed(a: address, b: address):
    x: address = Token(a).owner()
    y: address = Token(b).owner()
    self.mixed = convert(x, uint256) ^ convert(y, uint256)

@external
@view
def wrapped() -> uint64:
    return unsafe_add(self.short, self.short)

@external
@view
def two_conversions() -> uint64:
    return convert(block.timestamp, uint64) + convert(block.number, uint64)

@external
@view
def twice() -> int128:
    return convert(convert(block.timestamp, int256), int128)

@external
@view
def no_minus() -> uint256:
    return unsafe_sub(0, block.timestamp)
