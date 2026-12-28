# SPDX-License-Identifier: MIT OR Apache-2.0
# Texts in storage. The matrix next to this file holds runtimes compiled from it.

name: public(String[64])
symbol: public(String[10])
note: public(Bytes[40])
uris: public(HashMap[uint256, String[100]])
limit: public(uint256)

@external
def set(_name: String[64], _symbol: String[10], _note: Bytes[40], _uri: String[100]):
    self.name = _name
    self.symbol = _symbol
    self.note = _note
    self.uris[self.limit] = _uri

@view
@external
def title() -> String[64]:
    return self.name

@view
@external
def uri_of(_owner: address, _id: uint256) -> String[100]:
    return self.uris[_id]

# None of these is a text as it is stored.

@view
@external
def start() -> String[5]:
    return slice(self.name, 0, 5)

@view
@external
def joined() -> String[74]:
    return concat(self.name, self.symbol)

@view
@external
def size_of() -> uint256:
    return len(self.name)

@view
@external
def chosen() -> String[64]:
    if self.limit > 7:
        return self.symbol
    return self.name
