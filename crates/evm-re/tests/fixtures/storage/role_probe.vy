# SPDX-License-Identifier: MIT
# Repo-owned source for the `storage` compiler matrix (Vyper 0.3.1 to 0.4.0).

MINTER: constant(bytes32) = 0x9f2df0fed2c77648de5860a4cc508cd0818c85b8b8a1ab4ceeef8d981c8956a6
LEVEL: constant(uint256) = 9

plain: uint256  # 0
roles: HashMap[bytes32, HashMap[address, bool]]  # 1
admins: HashMap[bytes32, bytes32]  # 2

@external
def grant(who: address):
    assert self.roles[MINTER][msg.sender]
    self.roles[MINTER][who] = True
    self.plain = LEVEL

@external
@view
def admin() -> bytes32:
    return self.admins[MINTER]
