# SPDX-License-Identifier: MIT
# Repo-owned source for the `cfa_const_prop` compiler matrix (Vyper 0.2.4 through 0.3.9).

event Moved:
    value: uint256

event Turned:
    value: uint256

total: uint256
last: uint256


# Writes to a bounds-checked index, which must not hide the return address kept in memory.
@internal
@view
def _spread(v: uint256) -> uint256[3]:
    parts: uint256[3] = [v, v, v]
    n: uint256 = 0
    for i in range(3):
        n += 1
        parts[i] = parts[i] / n
    return parts


@internal
def _store(v: uint256) -> uint256:
    self.last = v
    return v + 1


# Has enough variables that Vyper 0.2 saves them with a loop around each internal call.
@internal
@view
def _shift(v: uint256, w: uint256) -> uint256:
    many: uint256[12] = [v, w, v, w, v, w, v, w, v, w, v, w]
    parts: uint256[3] = self._spread(v)
    many[parts[0] % 12] = w
    return many[3] + parts[2]


@external
def move(v: uint256):
    x: uint256 = self._shift(v, 1)
    self.total = x
    log Moved(x)


@external
def turn(v: uint256):
    many: uint256[12] = [v, v, v, v, v, v, v, v, v, v, v, v]
    y: uint256 = self._store(v)
    z: uint256 = self._shift(y, many[v % 12])
    log Turned(z)


# Same helpers and loops without effects: these must not inherit any. `mix` reads no state, which Vyper
# 0.2 does not let a `pure` function show, because it calls another one.
@external
@view
def peek(v: uint256) -> uint256:
    return self.total + self._shift(v, 2)


@external
@view
def mix(v: uint256) -> uint256:
    return self._shift(v, 3)
