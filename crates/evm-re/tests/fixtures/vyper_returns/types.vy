# SPDX-License-Identifier: MIT OR Apache-2.0
# Functions called `no_...` return something whose type the code does not show, or shows wrongly.
interface Other:
    def account() -> address: view
    def amount() -> uint256: view

event Moved:
    to: address

struct Entry:
    account: address
    text: String[40]

owner: public(address)
is_open: public(bool)
total: public(uint256)
small: public(int128)
root: public(bytes32)
balances: public(HashMap[address, uint256])
allowed: public(HashMap[address, HashMap[address, bool]])
found: public(address)
amount: public(uint256)
label: public(String[40])
no_writes: public(uint256)
count: public(uint256)
admin: public(address)
gate: public(address)
entry: Entry

@external
def set_owner(new: address):
    assert msg.sender == self.owner
    self.owner = new

@external
def set_all(a: bool, b: int128, c: bytes32, d: uint256):
    self.is_open = a
    self.small = b
    self.root = c
    self.total = d
    self.allowed[msg.sender][self.owner] = a
    self.balances[msg.sender] += d

@external
def set_text(text: String[40]):
    self.label = text
    self.entry.text = text
    self.entry.account = msg.sender

@external
def transfer(to: address) -> bool:
    log Moved(to)
    return True

@external
def read_amount(target: address):
    self.amount = Other(target).amount()

@external
def read_account(target: address):
    self.found = Other(target).account()

@external
def add_one():
    assert msg.sender == self.admin
    self.count += 1

@external
@view
def ask_gate() -> bool:
    return Other(self.gate).amount() > 5

@internal
@view
def _pick(n: uint256) -> address:
    if n > 3:
        return self.owner
    return self

@external
@view
def pick(n: uint256, m: uint256) -> address:
    first: address = self._pick(n)
    second: address = self._pick(m)
    if n > 7:
        return first
    return second

@external
@view
def pick_and_save(n: uint256) -> address:
    saved: uint256[12] = empty(uint256[12])
    saved[3] = n
    first: address = self._pick(n)
    if saved[3] > 9:
        return first
    return self._pick(saved[3])

@external
@view
def sender() -> address:
    return msg.sender

@external
@view
def is_owner(a: address) -> bool:
    return a == self.owner

@external
@view
def plus(a: uint256) -> uint256:
    return a + self.total

@external
@view
def less(a: int128) -> int128:
    return self.small - a

@external
@view
def pair() -> (address, uint256):
    return self.owner, self.total

@external
@pure
def version() -> String[8]:
    return "1.0.0"

@external
@view
def no_constant() -> uint256:
    return 7

@external
@view
def no_true() -> bool:
    return True

@external
@view
def no_sign() -> uint256:
    return convert(self.small, uint256)

@external
@pure
def no_bool(a: bool) -> uint256:
    return convert(a, uint256)

@external
@view
def no_text() -> Entry:
    return self.entry
