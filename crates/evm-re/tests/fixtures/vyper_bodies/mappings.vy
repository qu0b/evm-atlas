# SPDX-License-Identifier: MIT OR Apache-2.0
# Functions called `no_...` do something that a body cannot say.
struct User:
    since: uint256
    boss: address

owner: address
balanceOf: public(HashMap[address, uint256])
allowance: public(HashMap[address, HashMap[address, uint256]])
votes: public(HashMap[uint256, HashMap[address, uint256]])
is_minter: public(HashMap[address, bool])
boss: public(HashMap[uint256, address])
users: public(HashMap[address, User])
is_live: public(bool)

@external
def move(to: address, amount: uint256):
    self.balanceOf[msg.sender] -= amount
    self.balanceOf[to] += amount

@external
def approve(to: address, amount: uint256):
    self.allowance[msg.sender][to] = amount

@external
def vote(n: uint256, amount: uint256):
    self.votes[n][msg.sender] = amount

@external
def set_minter(who: address, yes: bool, n: uint256):
    self.is_minter[who] = yes
    self.boss[n] = who

@external
def join(chief: address):
    self.users[msg.sender].since = block.timestamp
    self.users[msg.sender].boss = chief
    self.owner = msg.sender
    self.is_live = not self.is_live

@external
@view
def has_joined(who: address) -> bool:
    return self.users[who].since != 0

@external
@view
def pair(who: address) -> (address, uint256):
    return self.owner, self.balanceOf[who]

@external
@view
def funds(who: address) -> uint256:
    assert who != self.owner
    return self.balanceOf[who]

@external
@view
def mine() -> uint256:
    return self.balanceOf[msg.sender]

@external
@view
def swapped(a: address, b: address) -> uint256:
    return self.allowance[b][a]

@external
@view
def no_half(who: address) -> uint256:
    return self.balanceOf[who] / 2

@external
@view
def twice(n: uint256, who: address) -> uint256:
    return self.votes[self.votes[n][who]][who]
