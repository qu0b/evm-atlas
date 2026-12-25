# SPDX-License-Identifier: MIT
# Repo-owned source for the `storage` compiler matrix (Vyper 0.2.8 to 0.4.3).
# Declares the same variables as `constant_key_probe.sol`, whose compiler hashes key and slot in the
# opposite order.

plain: uint256  # 0
unused_value: uint256  # 1
fees: HashMap[uint256, uint256]  # 2
flags: HashMap[bool, uint256]  # 3
nested: HashMap[uint256, HashMap[uint256, uint256]]  # 4
names: HashMap[String[40], uint256]  # 5
balances: HashMap[address, uint256]  # 6
unused_mapping: HashMap[address, uint256]  # 7


@external
def set_fee(x: uint256):
    self.fees[1] = x


@external
def close(x: uint256):
    self.flags[False] = x


@external
@view
def pair() -> uint256:
    return self.nested[7][1]


@external
def rename(name: String[40], x: uint256):
    self.names[name] = x


@external
def credit(x: uint256):
    self.balances[msg.sender] = x
    self.plain = x
