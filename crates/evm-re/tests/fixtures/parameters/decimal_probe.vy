# SPDX-License-Identifier: MIT
# Repo-owned source for the `parameters` compiler matrix (Vyper 0.3.0 to 0.3.10).

event Amount:
    amount: uint256

event Ratio:
    ratio: decimal

@external
def ratio(a: decimal, b: uint256, c: decimal[2]):
    log Ratio(a)
    log Amount(b)
    log Ratio(c[1])

# As large as the largest `decimal`, but no check of one.
@external
def amount(a: uint256, b: int128):
    assert a < 1701411834604692317316873037158841057270000000000
    log Amount(a)
