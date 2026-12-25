# SPDX-License-Identifier: MIT OR Apache-2.0
# Variables called `no_...` have a type that the code does not show. They stay `uint256`.
struct User:
    since: uint256
    boss: address
    score: int128

owner: address
total: uint256
small: int128
no_flag: bool
no_writes: address
balances: HashMap[address, uint256]
allowed: HashMap[address, HashMap[address, bool]]
by_type: HashMap[int128, address]
users: HashMap[address, User]
is_set: HashMap[uint256, bool]
no_flags: HashMap[uint256, uint256]
counts: HashMap[address, uint256]
levels: HashMap[address, uint256]
mixed: HashMap[uint256, uint256]
points: HashMap[address, HashMap[uint256, User]]

@external
def set_owner(new: address):
    assert msg.sender == self.owner
    self.owner = new

@external
def set_small(a: int128, b: uint256):
    self.small = a
    self.total = b
    self.no_flag = True

@external
@view
def read() -> address:
    return self.no_writes

@external
def move(to: address, amount: uint256):
    self.balances[msg.sender] -= amount
    self.balances[to] += amount

@external
def allow(to: address, yes: bool):
    self.allowed[msg.sender][to] = yes

@external
def set_type(a: int128):
    self.by_type[a] = msg.sender

@external
def join(boss: address, score: int128):
    self.users[msg.sender].since = block.timestamp
    self.users[msg.sender].boss = boss
    self.users[msg.sender].score = score

@external
def turn_on(n: uint256):
    self.is_set[n] = True

@external
def turn_off(n: uint256):
    self.is_set[n] = False

@external
def switch(n: uint256):
    self.no_flags[n] = 2

@external
def count(who: address):
    self.levels[who] = 3
    if self.counts[who] == 0:
        self.counts[who] = 1
    else:
        self.counts[who] += 1

@external
def mix(a: address, n: uint256):
    self.mixed[n] = 5
    self.mixed[convert(a, uint256)] = 6

@external
def point(n: uint256, boss: address):
    self.points[msg.sender][n].since = block.timestamp
    self.points[msg.sender][n].boss = boss
