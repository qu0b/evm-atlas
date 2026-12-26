interface Callee:
    def notify(x: uint256): nonpayable

event Event0_548e5cb9:
    field0: int256
    field1: int128
    field2: indexed(uint256)
    field3: indexed(bytes32)

struct Record:
    count: uint256
    owner: address
    open: bool

CONSTANT0: constant(bytes32) = 0x3046294a8469526e0ac203939714d9b9805e7b663cb6a934d0422922aab90978

CONSTANT1: constant(bytes32) = 0xfa085a0cd9d37c7ef552bd7de48c3d084020b1e9289f0c1b1893621a4cea432b

var0: HashMap[address, HashMap[address, uint256]]

var1: public(HashMap[uint256, HashMap[uint256, bytes32[2]]])

var2: HashMap[String[20], DynArray[uint128, 50]]

var3: DynArray[bytes4, 4]

var4: public(HashMap[int128, uint64])

var5: HashMap[address, HashMap[int128, int128]]

var6: uint128

@internal
@pure
def _helper0(a: uint256, b: uint256) -> uint256:
    c: uint256 = max(a, b)
    return c % 87 + b % 1000

@external
def function4_92727b91(free0: uint256, free1: uint256):
    assert free0 < 16444875367304159400, "text 1872811453"
    assert free1 != convert(self.var6, uint256), "text 89069851"
    self.var3[convert(convert(msg.sender, bytes32), uint256) % 4] = 0x00000020

@external
def function8_3da37c40(argument0: int128):
    local1: address = 0x00860114c6148acf4f27f96bD3254dd4b74B0c34
    self.var6 = convert(convert(convert(local1, bytes32), uint256) % 100, uint128)

@external
@pure
def function9_922b9d26(argument0: int256) -> bytes4:
    local1: uint256 = 2
    return 0xdf3814aa

@external
def function1_2198cac4():
    local0: uint128 = convert(self._helper0(convert(self.var6, uint256), max(0, 42496693269631158059905096427484413019943404241364735875771412397280773232671)) % 100, uint128)
    local1: uint128 = convert(convert(convert(msg.sender, bytes32), uint256) % 100, uint128)
    local2: uint128 = convert(max(convert(local1, uint256), convert(self.var6, uint256)) % 100, uint128)
    local3: bytes32 = CONSTANT1
    local4: address = msg.sender
    local5: address = msg.sender
    local6: address = msg.sender
    local7: address = 0x0082e28910AB83355984ea74AFF90097638b4fB1
    self.var0[msg.sender][msg.sender] = convert(local2, uint256)

@external
def function2_d37ae7b3(free0: uint256, free1: uint256, argument0: bytes4):
    local1: int128 = convert(block.timestamp % 100, int128)
    if free0 == convert(self.var6, uint256):
        raise "text 891499870"
    if free1 < 1717056915367381507:
        raise "text 1938623985"
    self.var1[block.timestamp][convert(self.var6, uint256)][block.timestamp % 2] = convert(convert(self.var6, uint256), bytes32)

@external
@view
def function3_1804f552(argument0: bytes32, argument1: bytes4, argument2: bool, argument3: address) -> (uint256, uint256[3], address):
    return convert(self.var2["text 2423082074"][convert(argument0, uint256) % 50], uint256), [convert(convert(argument3, bytes32), uint256), convert(convert(argument3, bytes32), uint256), convert(argument0, uint256)], argument3

@internal
@view
def _function6_44a5f925(free0: uint256, free1: uint256) -> (int128, int256):
    assert free0 != convert(self.var6, uint256), "text 1396099339"
    if free1 > 55977505773985292:
        raise "text 3538787079"
    return self.var5[msg.sender][convert(block.timestamp % 100, int128)], convert(block.timestamp % 100, int256)

@external
def function0_44b35892(argument0: uint256, argument1: address, argument2: int128):
    local3: address = argument1
    local4: bool = ((convert(convert(local3, bytes32), uint256) % 1000 + convert(convert(msg.sender, bytes32), uint256) % 77) > 7)
    log Event0_548e5cb9(convert(min(0, convert(local4, uint256)) % 100, int256), convert(convert(convert(argument1, bytes32), uint256) % 100, int128), (convert(convert(local3, bytes32), uint256) % 1000 + 3599462217971663002777860451565344196954391352494855601067136451398897929971 % 77), convert(argument0, bytes32))

@external
@view
def function6_44a5f925(free0: uint256, free1: uint256) -> (int128, int256):
    return self._function6_44a5f925(free0, free1)

@external
def function5_f0f98b7e(argument0: address, argument1: address, argument2: int256, argument3: uint8):
    local4: bytes32 = convert(convert(self.var6, uint256), bytes32)
    local5: uint64 = convert(max(convert(local4, uint256), convert(local4, uint256)) % 100, uint64)
    local6: bytes32 = convert(convert(convert(argument1, bytes32), uint256), bytes32)
    local7: uint256 = convert(convert(argument1, bytes32), uint256)
    local8: bool = (convert(convert(msg.sender, bytes32), uint256) > 7)
    local9: int128 = convert(convert(local8, uint256) % 100, int128)
    local10: uint8 = convert(convert(CONSTANT0, uint256) % 100, uint8)
    local11: uint64 = convert(self._helper0(convert(local10, uint256), convert(local5, uint256)) % 100, uint64)
    self.var4[convert(convert(argument3, uint256) % 100, int128)] = convert(local7 % 100, uint64)

@external
def __default__():
    pass
