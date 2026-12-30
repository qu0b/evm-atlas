# Results that are one of two words, and results that were copied in memory.
# For 0.4, `Pair({who: p, amount: q})` was written as `Pair(who=p, amount=q)`.

struct Pair:
    who: address
    amount: uint256

struct Wide:
    a: address
    b: address
    c: uint256
    d: int128
    e: bool

limit: uint256
stored: uint256
lowest: int128
cap: uint8
is_on: bool
pairs: HashMap[address, Pair]
wides: HashMap[address, Wide]

@external
def write(a: uint256, b: int128, c: uint8, p: address, q: uint256, f: bool):
    self.limit = a
    self.stored = q
    self.lowest = b
    self.cap = c
    self.is_on = f
    self.pairs[p] = Pair({who: p, amount: q})
    self.wides[p] = Wide({a: p, b: p, c: q, d: b, e: f})

@external
@view
def lower(a: uint256) -> uint256:
    return min(a, self.limit)

@external
@view
def upper() -> uint256:
    return max(self.limit, self.stored)

@external
@view
def higher() -> int128:
    return max(self.lowest, 5)

@external
@view
def smaller() -> uint8:
    return min(self.cap, 7)

@external
@view
def no_sign() -> uint256:
    return convert(max(self.lowest, 0), uint256)

@external
@view
def three() -> uint256:
    return min(max(self.limit, self.stored), 10 ** 20)

@external
@view
def pair_of(p: address) -> Pair:
    return self.pairs[p]

@external
@view
def wide_of(p: address) -> Wide:
    x: Wide = self.wides[p]
    return x

@external
@view
def made_pair(q: uint256) -> Pair:
    x: Pair = Pair({who: msg.sender, amount: q})
    y: Pair = x
    return y

@external
@view
def no_constants(a: uint256) -> uint256:
    return min(3, 7) + 0

@external
@view
def no_mixture() -> uint256:
    return self.limit ^ self.stored

@external
@view
def no_choice(a: uint256) -> uint256:
    return a ^ ((self.limit ^ self.stored) * convert(self.is_on, uint256))

@external
@view
def no_product(a: uint256) -> uint256:
    return self.limit ^ unsafe_mul(self.limit ^ self.stored, a)
