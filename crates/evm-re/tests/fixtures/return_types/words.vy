# SPDX-License-Identifier: MIT OR Apache-2.0
# Vyper returns words as they are: nothing distinguishes these types.
owner: public(address)
active: public(bool)
amount: public(uint256)
title: public(String[32])

@external
@view
def is_owner(who: address) -> bool:
    return who == self.owner
