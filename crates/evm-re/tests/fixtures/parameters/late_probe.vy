# SPDX-License-Identifier: MIT
# Repo-owned source for the `parameters` compiler matrix (Vyper 0.1.0-beta.16 to 0.3.3).
# A parameter that only the last line uses, behind more rounds than a run has steps for.

total: uint256
owner: address

@external
def last(a: uint256, b: address, c: uint256):
    x: uint256 = a
    for i in range(250):
        for j in range(20):
            if x > 1000:
                x = x / 2 + 7
            x += 3
    self.owner = b
    self.total = x / c

@external
def middle(a: address, b: uint256, c: uint256, d: uint256):
    x: uint256 = 1
    for i in range(250):
        for j in range(20):
            if x > 1000:
                x = x / 2 + 7
            x += 3
    self.owner = a
    self.total = x + d

@external
def preset(a: uint256, b: address, c: uint256, d: uint256 = 5):
    x: uint256 = a
    for i in range(250):
        for j in range(20):
            if x > 1000:
                x = x / 2 + 7
            x += 3
    self.owner = b
    self.total = x / c + d

@external
def nothing():
    x: uint256 = 1
    for i in range(250):
        for j in range(20):
            if x > 1000:
                x = x / 2 + 7
            x += 3
    self.total = x

@external
def plain(a: address, b: uint256):
    self.owner = a
    self.total = b
