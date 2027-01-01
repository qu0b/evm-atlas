# SPDX-License-Identifier: MIT
# Repo-owned source for the `parameters` compiler matrix (Vyper 0.2.8 to 0.3.4).
# Before 0.3.0, an internal function returns to a place that the caller computes with `PC`.

owner: address
total: uint256
shares: HashMap[address, uint256]

@internal
def _settle(who: address):
    self.total += self.shares[who]

@internal
def _half(x: uint256) -> uint256:
    return x / 2

@external
def withdraw(amount: uint256):
    self._settle(msg.sender)
    self.shares[msg.sender] = amount

@external
def approve(spender: address, amount: uint256):
    self._settle(spender)
    self.shares[spender] = amount

@external
def split(a: uint256, b: address, c: uint256):
    self.total = self._half(a) + self._half(c)
    self.owner = b
