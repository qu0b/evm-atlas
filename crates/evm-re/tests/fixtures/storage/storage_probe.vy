# SPDX-License-Identifier: MIT
# Repo-owned source for the `storage` compiler matrix (Vyper 0.3.1 to 0.4.0).

struct Position:
    amount: uint256
    since: uint256

owner: address  # 0
last_seen: uint256  # 1, only written
balances: HashMap[address, uint256]  # 2
allowances: HashMap[address, HashMap[address, uint256]]  # 3
positions: HashMap[address, Position]  # 4
unused_value: uint256  # 5
unused_mapping: HashMap[address, uint256]  # 6


@external
def claim(new_owner: address):
    assert msg.sender == self.owner
    self.owner = new_owner
    self.last_seen = block.number


@external
def transfer_from(sender: address, to: address, amount: uint256):
    self.allowances[sender][msg.sender] -= amount
    self.balances[sender] -= amount
    self.balances[to] += amount


@external
@view
def since(who: address) -> uint256:
    return self.positions[who].since
