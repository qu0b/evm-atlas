# SPDX-License-Identifier: MIT
# Repo-owned source for the `parameters` compiler matrix (Vyper 0.3.3 to 0.3.7).
# Nothing reads some of the parameters, so only the size of the calldata shows them. The source compares that size as well.

total: uint256
owner: address

@external
def unread(a: address, b: uint256, c: uint256):
    self.owner = a

@external
def ignored(a: uint256):
    self.total = 1

@external
def text(a: uint256, b: Bytes[64], c: uint256):
    self.total = len(b)

@external
def sized():
    assert self.total != 7 and len(msg.data) == 36
    self.total = 2

@external
def plain(a: address):
    self.owner = a
