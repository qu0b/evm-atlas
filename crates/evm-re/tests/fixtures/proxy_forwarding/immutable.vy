# SPDX-License-Identifier: MIT OR Apache-2.0
# Target fixed at deployment. Runtimes in matrix.txt are what the constructor returns.
# @version ^0.3.7

TARGET: immutable(address)

@external
@payable
def __init__():
    TARGET = 0x1111111111222222222233333333334444444444

@external
@payable
def __default__():
    raw_call(TARGET, msg.data, is_delegate_call=True)
