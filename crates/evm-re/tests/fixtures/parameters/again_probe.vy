# SPDX-License-Identifier: MIT
# Repo-owned source for the `parameters` compiler matrix (Vyper 0.2.8 to 0.3.1).
# Before 0.3.0 each use loads a parameter from the calldata again, whatever its type is.

owner: address
last: address
part: int128
total: uint256

@external
def again(a: address, b: bool, c: int128, d: uint256):
    self.owner = a
    self.part = c
    if b:
        self.last = a
        self.part = c + 1
    assert b
    self.total = d

# Before 0.3.0 the code reads the lock before it checks the parameters.
@external
@nonreentrant("lock")
def locked(a: address, b: bool, c: int128):
    self.owner = a
    self.part = c
    assert b
