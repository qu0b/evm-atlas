# SPDX-License-Identifier: MIT OR Apache-2.0
# pragma version >=0.3.10
# Vyper 0.3.10 needs @external in place of @deploy.
KEY: immutable(bytes32)
total: uint256

@deploy
def __init__(key: bytes32):
    KEY = key

@external
def a(x: uint256):
    self.total = x

@external
@view
def b() -> bytes32:
    return KEY

@external
@view
def c() -> uint256:
    return self.total

@external
@view
def d(x: uint256) -> uint256:
    return x + self.total

@external
def e():
    self.total += 1
