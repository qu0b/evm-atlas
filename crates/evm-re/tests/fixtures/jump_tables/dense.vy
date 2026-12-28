# SPDX-License-Identifier: MIT OR Apache-2.0
# pragma version >=0.3.10
# Vyper 0.3.10 needs @external in place of @deploy.
KEY: immutable(bytes32)
total: uint256

@deploy
def __init__(key: bytes32):
    KEY = key

@external
@view
def key() -> bytes32:
    return KEY

@external
def wide(x: uint256[9]):
    self.total = x[8]

@external
@payable
def f01():
    self.total = 1

@external
def f02():
    self.total = 2

@external
def f03():
    self.total = 3

@external
def f04():
    self.total = 4

@external
def f05():
    self.total = 5

@external
def f06():
    self.total = 6

@external
def f07():
    self.total = 7

@external
def f08():
    self.total = 8

@external
def f09():
    self.total = 9

@external
def f10():
    self.total = 10

@external
def f11():
    self.total = 11

@external
def f12():
    self.total = 12

@external
def f13():
    self.total = 13

@external
def f14():
    self.total = 14

@external
def f15():
    self.total = 15

@external
def f16():
    self.total = 16

@external
def f17():
    self.total = 17

@external
def f18():
    self.total = 18

@external
def f19():
    self.total = 19

@external
def f20():
    self.total = 20
