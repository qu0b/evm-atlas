# SPDX-License-Identifier: MIT
# Repo-owned source for the `parameters` compiler matrix (Vyper 0.3.7 to 0.4.3).
# One function reads the calldata on its own. That must not change what is known about the others.

total: uint256

@external
def one(a: DynArray[uint256, 4], b: uint256):
    self.total = a[0] + b

@external
def two(a: DynArray[uint256, 4], b: DynArray[address, 3], c: Bytes[64]):
    self.total = a[0] + convert(b[0], uint256) + len(c)

@external
def other(a: address):
    assert convert(slice(msg.data, 36, 32), uint256) == self.total
    self.total = convert(a, uint256)
