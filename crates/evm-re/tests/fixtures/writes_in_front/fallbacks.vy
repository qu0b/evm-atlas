# @version >=0.2.8

# A call that matches no function writes. That says nothing about the functions.
count: uint256
last: address

@external
@payable
def __default__():
    self.last = msg.sender

@external
@pure
def pure1(a: uint256) -> uint256:
    return bitwise_xor(a, 1)

@external
@view
def view1() -> uint256:
    return self.count

@external
def write1(a: uint256):
    self.count = a

@external
@payable
def pay1():
    self.count = msg.value

@external
@pure
def pure2(a: uint256) -> uint256:
    return bitwise_xor(a, 2)

@external
@view
def view2() -> uint256:
    return self.count

@external
def write2(a: uint256):
    self.count = a

@external
@payable
def pay2():
    self.count = msg.value

@external
@pure
def pure3(a: uint256) -> uint256:
    return bitwise_xor(a, 3)

@external
@view
def view3() -> uint256:
    return self.count

@external
def write3(a: uint256):
    self.count = a

@external
@payable
def pay3():
    self.count = msg.value

@external
@pure
def pure4(a: uint256) -> uint256:
    return bitwise_xor(a, 4)

@external
@view
def view4() -> uint256:
    return self.count

@external
def write4(a: uint256):
    self.count = a

@external
@payable
def pay4():
    self.count = msg.value
