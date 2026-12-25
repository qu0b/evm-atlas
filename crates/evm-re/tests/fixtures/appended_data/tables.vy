# SPDX-License-Identifier: MIT OR Apache-2.0
# pragma version >=0.3.10
owner: address
total: uint256

@external
def a(x: uint256):
    self.total = x

@external
def b():
    assert msg.sender == self.owner
    selfdestruct(self.owner)

@external
@view
def c() -> uint256:
    return self.total

@external
def d(to: address):
    raw_call(to, b"", is_delegate_call=True)

@external
def e(to: address):
    raw_call(to, b"")

@external
def f() -> address:
    return create_minimal_proxy_to(self.owner)
