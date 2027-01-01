# SPDX-License-Identifier: MIT OR Apache-2.0
# Calls of other contracts. The matrix next to this file holds runtimes compiled from it.
# @version >=0.2.8

interface Token:
    def totalSupply() -> uint256: view
    def transfer(a: address, b: uint256) -> bool: nonpayable
    def poke(): nonpayable

last: public(uint256)

@external
def ask(a: address):
    self.last = Token(a).totalSupply()

@external
@view
def peek(a: address) -> uint256:
    return Token(a).totalSupply()

@external
def give(a: address, b: address, v: uint256):
    assert Token(a).transfer(b, v)
    self.last = v

@external
def poke(a: address):
    Token(a).poke()
