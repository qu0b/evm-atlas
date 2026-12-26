# SPDX-License-Identifier: MIT
# Repo-owned source for the `parameters` compiler matrix (Vyper 0.3.4 to 0.5.0b1).

event Amount:
    amount: uint256

event Account:
    account: address

struct Item:
    amount: uint256
    owner: address
    text: Bytes[10]

# A length would be the first word behind the offset.
struct Tagged:
    tag: bytes16
    owner: address
    text: Bytes[40]

tags: HashMap[bytes16, uint256]
size: uint256

@external
def lists(a: DynArray[address, 5], b: DynArray[uint256, 5], c: bool):
    log Account(a[0])
    log Amount(b[0])
    if c:
        log Amount(1)

@external
def pairs(a: DynArray[bool[2], 5], b: uint256):
    if a[0][1]:
        log Amount(b)

@external
def item(a: Item, b: uint256, c: address):
    log Amount(a.amount)
    log Account(a.owner)
    self.size = len(a.text)
    log Account(c)

@external
def tagged(a: Tagged):
    self.tags[a.tag] = 1
    log Account(a.owner)
    self.size = len(a.text)

# Since 0.4.0 the code asks for two words, before that for the length of the text as well.
@external
def texts(a: Bytes[40], b: uint256):
    log Amount(len(a))

@external
def text(a: Bytes[40]):
    log Amount(len(a))

@external
def limit(a: uint256, b: address):
    assert a < 100
    log Account(b)

@external
def narrow(a: uint8, b: bool, c: bytes4, d: uint96):
    log Amount(convert(a, uint256))
    if b:
        log Amount(convert(d, uint256))
    log Amount(convert(c, uint256))

@external
def nested(a: DynArray[DynArray[address, 2], 5], b: bool):
    log Account(a[0][1])
    if b:
        log Amount(1)
