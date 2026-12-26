# SPDX-License-Identifier: MIT
# Repo-owned source for the Vyper rows of the `immutable_branches` compiler matrix (vyper >= 0.3.1). From 0.4.0 on, the
# decorator of `__init__` is `@deploy`. Both flags of the fixture are true, but they are different variables.

BUYING: immutable(bool)
SELLING: immutable(bool)
DIVISOR: immutable(uint256)
CAP: immutable(uint256)

bought: uint256
sold: uint256
closed: uint256

@external
def __init__(buying: bool, selling: bool, divisor: uint256, cap: uint256):
    BUYING = buying
    SELLING = selling
    DIVISOR = divisor
    CAP = cap

@external
def trade(amount: uint256):
    if BUYING:
        if SELLING:
            self.bought = amount
        else:
            self.sold = amount
    else:
        self.closed = amount

# Fails if the constructor got a zero.
@external
@view
def rest(amount: uint256) -> uint256:
    return amount % DIVISOR

@external
def limited(amount: uint256):
    if CAP == 0:
        self.bought = amount
    else:
        assert amount <= CAP
        self.sold = amount
