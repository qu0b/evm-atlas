# @version ^0.3.10
# SPDX-License-Identifier: MIT
# Enough functions for a table of jumps. Slots: total 0, balance_of 1, allowed 2, owner 3.

event Transfer:
    sender: indexed(address)
    receiver: indexed(address)
    amount: uint256

total: public(uint256)
balance_of: public(HashMap[address, uint256])
allowed: public(HashMap[address, HashMap[address, uint256]])
owner: public(address)

@external
def transfer(receiver: address, amount: uint256) -> bool:
    self.balance_of[msg.sender] -= amount
    self.balance_of[receiver] += amount
    log Transfer(msg.sender, receiver, amount)
    return True

@external
def transfer_from(sender: address, receiver: address, amount: uint256) -> bool:
    self.allowed[sender][msg.sender] -= amount
    self.balance_of[sender] -= amount
    self.balance_of[receiver] += amount
    log Transfer(sender, receiver, amount)
    return True

@external
def approve(spender: address, amount: uint256) -> bool:
    self.allowed[msg.sender][spender] = amount
    return True

@external
def mint(receiver: address, amount: uint256):
    assert msg.sender == self.owner
    self.total += amount
    self.balance_of[receiver] += amount
    log Transfer(empty(address), receiver, amount)

@external
@payable
def buy():
    self.total += msg.value
    self.balance_of[msg.sender] += msg.value
