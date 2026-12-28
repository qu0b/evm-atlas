# SPDX-License-Identifier: MIT
# Repo-owned source for the `storage` compiler matrix (Vyper 0.3.9 to 0.4.0).

struct Point:
    x: uint256
    y: uint256

plain: uint256  # 0
totals: uint256[5]  # 1 to 5
queue: DynArray[uint256, 10]  # length at 6, items at 7 to 16
points: DynArray[Point, 4]  # length at 17, items at 18 to 25
unused_array: uint256[4]  # 26 to 29
history: uint256[100000000000000000000000000000]  # 30 to 10^29 + 29
last: uint256  # 10^29 + 30
balances: HashMap[address, uint256]  # 10^29 + 31


@external
def add(i: uint256, amount: uint256):
    self.totals[i] += amount
    self.history[i] = amount
    self.balances[msg.sender] += amount
    self.last = amount


@external
@view
def queued(i: uint256) -> uint256:
    return self.queue[i]


@external
@view
def height(i: uint256) -> uint256:
    return self.points[i].y


# A bounded number that is not used as an index.
@external
def limited(amount: uint256):
    assert amount < 9
    self.plain = amount + 77
