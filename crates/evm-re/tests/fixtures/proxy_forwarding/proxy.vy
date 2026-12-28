# SPDX-License-Identifier: MIT OR Apache-2.0
# Forwards unmatched calls to a storage target. Compiled runtimes are in matrix.txt.
# @version ^0.3.7

admin: public(address)
target: public(address)

@external
def set_target(next: address):
    assert msg.sender == self.admin
    self.target = next

@external
@payable
def __default__():
    raw_call(self.target, msg.data, is_delegate_call=True)
