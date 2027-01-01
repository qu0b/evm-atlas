# SPDX-License-Identifier: MIT
# Repo-owned source for the `parameters` compiler matrix (Vyper 0.3.0 to 0.5.0b3).
# The result of `convert` is checked like a parameter of the narrow type.

owner: address
total: uint256
last: address
marks: HashMap[address, uint256]

@internal
def _keep(x: uint256):
    self.last = convert(x, address)

# Vyper decodes `b` first.
@external
def behind(a: uint256, b: address) -> address:
    return convert(a, address)

@external
def stored(a: uint256, b: address):
    self.owner = b
    self.last = convert(a, address)

@external
def twice(a: uint256):
    x: address = convert(a, address)
    self.total = a
    self.last = x

@external
def passed(a: uint256):
    self._keep(a)

# A key goes to memory as well, but to the words in front of all variables.
@external
def marked(a: uint256):
    self.marks[convert(a, address)] = 1

@external
def sent(a: bytes32) -> uint256:
    return convert(a, address).balance

# The code is the same as for an address.
@external
def plain(a: uint256) -> address:
    return convert(a, address)

@external
def narrow(a: address, b: bool, c: int128, d: bytes32):
    self.last = a
    if b:
        self.owner = a
    assert c > 3
    assert a != msg.sender
    self.total = convert(d, uint256)

# With one argument, the code writes the default value first. With two, it decodes `b` first.
@external
def filled(a: address, b: bool = True):
    if b:
        self.last = a

@external
def noted(a: address, b: Bytes[40] = b"nothing"):
    self.last = a
    self.total = len(b)
