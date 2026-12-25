# SPDX-License-Identifier: MIT
# Repo-owned source for the `parameters` compiler matrix (Vyper 0.2.4 to 0.4.0).

event Amount:
    amount: uint256

event Signed:
    amount: int128

event Account:
    account: address

event Text:
    text: String[40]

pair: uint256[2]

@external
def nothing():
    log Amount(1)

@external
def numbers(a: uint256, b: int128):
    log Amount(a)
    log Signed(b)

@external
def flags(a: address, b: bool, c: bytes32):
    log Account(a)
    if b:
        log Amount(convert(c, uint256))

@external
def texts(a: String[40], b: Bytes[20], c: uint256):
    log Text(a)
    log Amount(len(b))
    log Amount(c)

# The check of the index is no check for a `bool`.
@external
def index(a: uint256):
    log Amount(self.pair[a])

# A conversion checks the value in the same way as a parameter of type `int128` from 0.2.16 on.
@external
def converted(a: uint256):
    log Signed(convert(a, int128))

@external
def unread(a: uint256, b: address):
    log Account(b)
