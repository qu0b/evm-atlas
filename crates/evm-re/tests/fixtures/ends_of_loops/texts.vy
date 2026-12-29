# @version ^0.3.3
# SPDX-License-Identifier: MIT
# Slots: note 0 to 10 (the length, then 320 bytes), first 11, name 12 to 14, second 15. Vyper 0.2 keeps one slot more for each
# text. Only the constructor writes `first` and `second`, each right behind a text. Vyper 0.4 wants `@deploy` in front of it.

note: String[320]
first: address
name: String[64]
second: uint256

@external
def __init__():
    self.first = msg.sender
    self.second = 7

@external
def set_note(text: String[320]):
    self.note = text

@external
def set_name(text: String[64]):
    self.name = text

@external
@view
def both() -> (address, uint256):
    return self.first, self.second
