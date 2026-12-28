interface Callee:
    def notify(x: uint256): nonpayable
    def owner() -> address: view

event Event0_58cb686b:
    pass

event Event1_81d198c8:
    pass

struct Record:
    count: uint256
    owner: address
    open: bool

CONSTANT0: constant(bytes32) = 0xbdb668e883e4a329398fabf74ced90393f74cd1bc87d832c056c42d99f3be883

var0: address

var1: bytes32[1000000000]

var2: HashMap[bytes32, uint256]

var3: HashMap[address, String[20]]

var4: Record[1000000000]

var5: public(HashMap[bool, address])

var6: address

var7: int128[1000000000]

var8: HashMap[bool, bool[3]]

var9: HashMap[int128, bool]

var10: HashMap[bytes32, address[2]]

result0: public(int128)

result1: public(bytes32)

result2: public(address)

result3: public(uint256)

result4: public(int128)

result5: public(uint256)

result6: public(HashMap[address, uint256])

@internal
@pure
def _helper0(a: uint256, b: uint256) -> uint256:
    c: uint256 = max(a, b)
    return c % 858 + b % 1000

@internal
def _function26_ef036c61(free0: uint256, free1: uint256, argument0: address):
    local1: address = argument0
    local2: uint256 = block.timestamp
    local3: uint256 = (block.timestamp % 2**64)
    local4: bytes32 = convert(local3, bytes32)
    local5: address = argument0
    local6: uint256 = (free0 % 2**8)
    local7: address = self.var0
    local8: int128 = convert(block.timestamp % 100, int128)
    self.result3 = free1
    self.result4 = convert(free1, int128) + 1

@internal
def _function22_6334780e(argument0: String[20]):
    local1: uint256 = (block.timestamp % 2**64)
    local2: address = 0x00ac934120609c81003E059b45B71e081A0A1890
    for n in range(5):
        self.result0 = n

@internal
@view
def _function4_f1aa15f7(argument0: bool, argument1: bool) -> uint256:
    return self.var2[convert(convert(argument0, uint256), bytes32)]

@internal
def _function24_ddbb5bde(free0: uint256):
    local0: int128 = convert(block.timestamp % 100, int128)
    local1: bool = True
    local2: bytes32 = convert(max((block.timestamp % 2**64), ((block.timestamp % 2**8) % 1000 + convert(local1, uint256) % 77)), bytes32)
    local3: bytes32 = convert(convert(local1, uint256), bytes32)
    local4: uint256 = convert(convert(self.var0, bytes32), uint256)
    local5: bytes32 = convert(self._helper0(convert(local1, uint256), block.timestamp), bytes32)
    local6: uint256 = max(convert(local2, uint256), self._helper0(local4, convert(local3, uint256)))
    local7: uint256 = convert(convert(self.var6, bytes32), uint256)
    self.result1 = convert(free0, bytes32)
    self.result2 = convert(convert(free0, bytes32), address)

@external
def function28_ea970784(free0: uint256, argument0: uint256):
    local1: uint256 = block.timestamp
    assert free0 < 5944974210905656026, "text 3300097826"
    self.result5 = bitwise_xor(convert(convert(Callee(self.var0).owner(), bytes32), uint256), convert(convert(Callee(self.var0).owner(), bytes32), uint256))

@external
def function9_8e6918b():
    self.var6 = self.var0

@external
@view
def function3_b2a26499(argument0: String[20]) -> uint256:
    return convert(self.var1[convert(convert(self.var6, bytes32), uint256) % 1000000000], uint256)

@external
def function13_54377e9c():
    local0: bool = (convert(convert(self.var6, bytes32), uint256) > 7)
    local1: address = self.var0
    self.var10[convert(convert(convert(msg.sender, bytes32), uint256), bytes32)][block.timestamp % 2] = local1

@external
@pure
def function20_e71db3ee(free0: uint256, free1: uint256, free2: uint256, argument0: bytes32, argument1: address, argument2: String[20]) -> int128:
    local3: bytes32 = convert(convert(convert(argument1, bytes32), uint256), bytes32)
    local4: uint256 = convert(local3, uint256)
    if free0 == local4:
        raise "text 2922770744"
    if free1 > 4329800033774559691:
        raise "text 3095833691"
    return -convert(free2, int128)

@external
def function12_6691387f(argument0: String[20], argument1: address, argument2: bool, argument3: bytes32):
    self.var9[convert(convert(convert(argument1, bytes32), uint256) % 100, int128)] = argument2

@external
def function26_ef036c61(free0: uint256, free1: uint256, argument0: address):
    self._function26_ef036c61(free0, free1, argument0)

@external
@pure
def function16_2974dcb2(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, free6: uint256, argument0: address, argument1: String[20], argument2: bytes32) -> (uint256, String[20]):
    local3: address = 0x00eaA095daEBf5AD63811E012B6833B462BDB282
    local4: int128 = convert(((convert(convert(argument0, bytes32), uint256) % 1000 + convert(convert(local3, bytes32), uint256) % 77) % 1000 + convert(convert(argument0, bytes32), uint256) % 77) % 100, int128)
    local5: uint256 = (free0 % 2**160)
    local6: int128 = convert((local5 % 1000 + convert(convert(local3, bytes32), uint256) % 77) % 100, int128)
    local7: address = argument0
    local8: address = convert(keccak256(convert(free1, bytes32)), address)
    local9: bool = (max((free2 % 2**8), max(convert(argument2, uint256), local5)) > 7)
    local10: bytes32 = argument2
    if free3 != (free4 % 2**160):
        raise "text 2568719892"
    if free5 > 7050909320309123107:
        raise "text 1597520136"
    return (free6 % 2**128), argument1

@external
@pure
def function18_87aac4e9(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, argument0: String[20]) -> (address, address, uint256):
    if free0 == (35135163245452129524961132815102454983002265645216616354983445291978428073180 % 1000 + (free1 % 2**8) % 77):
        raise "text 2566345466"
    return convert(keccak256(convert(free3, bytes32)), address), convert(keccak256(convert(free2, bytes32)), address), (free4 % 2**64)

@external
@pure
def function17_d1164111(free0: uint256, free1: uint256, argument0: address, argument1: bytes32, argument2: address = 0x00Bc8c21A91CA738FE2B473156f6023fad2432DF, argument3: bool = False) -> uint256:
    local4: uint256 = max(max(convert(argument1, uint256), convert(convert(argument2, bytes32), uint256)), min(convert(argument1, uint256), (free0 % 2**128)))
    return (free1 % 2**128)

@external
def function22_6334780e(argument0: String[20]):
    self._function22_6334780e(argument0)

@external
def function1_86f2ecd(argument0: bool):
    log Event1_81d198c8()

@external
@view
def function6_459233a7(free0: uint256) -> uint256:
    local0: uint256 = block.timestamp
    local1: address = 0x003ECB8173d55082Ad138AA7d9c2814317DE4062
    local2: bytes32 = convert((convert(CONSTANT0, uint256) % 1000 + local0 % 77), bytes32)
    local3: address = convert(keccak256(convert(block.timestamp, bytes32)), address)
    local4: address = local1
    local5: bytes32 = local2
    local6: bool = (convert(convert(self.var6, bytes32), uint256) > 7)
    local7: int128 = convert(convert(convert(local3, bytes32), uint256) % 100, int128)
    assert free0 < 16784317401768962139, "text 862292838"
    return len(self.var3[self.var0])

@external
def function29_576e06dd(free0: uint256, free1: uint256, free2: uint256, argument0: bool, argument1: bytes32, by_whom: address = msg.sender):
    local3: uint256 = (free0 % 2**128)
    local4: address = by_whom
    if free1 < 14631250983375213236:
        raise "text 4016780193"
    if free2 != block.timestamp:
        raise "text 3467322519"
    self.result6[by_whom] = (25990854332757665860353850317249900978819166995087924342778946034039330288766 % 1000 + (block.timestamp % 2**8) % 77)

@external
def function8_ea35b0f0(free0: uint256, argument0: int128, argument1: String[20]):
    local2: bool = False
    if free0 != convert(local2, uint256):
        raise "text 4072925471"
    self.var5[(convert(convert(msg.sender, bytes32), uint256) > 7)] = msg.sender

@external
@pure
def function15_733a824e(argument0: uint256, argument1: int128 = 119106020961625047874598864975846487996, argument2: bool = False) -> bool:
    return (argument0 > 7)

@external
def function0_6698e4c7(argument0: int128, argument1: uint256, argument2: String[20]):
    local3: uint256 = argument1
    local4: address = self.var6
    for i in range(9):
        log Event0_58cb686b()

@external
def function2_930b559e(free0: uint256):
    if free0 == convert(convert(self.var6, bytes32), uint256):
        raise "text 2886018923"
    self.var0 = 0x009BE4f261344c54Cb30C5FaBC63A9b1ee627fbE

@external
@view
def function4_f1aa15f7(argument0: bool, argument1: bool) -> uint256:
    return self._function4_f1aa15f7(argument0, argument1)

@external
def function10_67c5d98c(free0: uint256, argument0: bytes32, argument1: String[20]):
    local2: int128 = convert(self._helper0(convert(argument0, uint256), convert(argument0, uint256)) % 100, int128)
    local3: bytes32 = convert(convert(convert(self.var6, bytes32), uint256), bytes32)
    local4: bool = (convert(convert(msg.sender, bytes32), uint256) > 7)
    local5: address = self.var0
    local6: int128 = -convert(free0, int128)
    local7: uint256 = 38496473738108577606040085991019839000464867852355315220962513492927016940513
    local8: bytes32 = convert(convert(convert(msg.sender, bytes32), uint256), bytes32)
    local9: address = local5
    for i in range(8):
        self.var7[convert(argument0, uint256) % 1000000000] = convert(convert(convert(self.var0, bytes32), uint256) % 100, int128)

@external
@pure
def function14_a9b2f700(free0: uint256, free1: uint256, argument0: bytes32, argument1: String[20], argument2: address) -> bytes32[4]:
    return [argument0, argument0, convert(max(34844951833858510966131536061526518726908216776029839981832411362527029185374, convert(convert(argument2, bytes32), uint256)), bytes32), convert(max((free0 % 2**8), (free1 % 2**160)), bytes32)]

@external
def function7_e57839e1(free0: uint256):
    local0: bool = ((self._helper0(10271963617785572634764708497641040155839899758420870095541226585871461652222, 0) % 1000 + (block.timestamp % 2**128) % 77) > 7)
    local1: uint256 = convert(CONSTANT0, uint256)
    local2: uint256 = local1
    local3: uint256 = (free0 % 2**160)
    local4: bool = (self._helper0(41718484312945987276046497062888191614341676032484109969633100201317718332130, 7) > 7)
    local5: int128 = convert(convert(local4, uint256) % 100, int128)
    local6: bool = local0
    local7: address = self.var6
    self.var4[convert(convert(self.var6, bytes32), uint256) % 1000000000] = Record({count: (27109753088931972130794967344670996190106661571250514747124479747562127011999 % 1000 + convert(local0, uint256) % 77), owner: 0x004A62F6f8b8dfdCe12d08eE0D3024Fce9ce54Bf, open: (local2 > 7)})

@external
@pure
def function21_b356a794(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, argument0: address, argument1: address, argument2: address, argument3: address) -> (bytes32[2], int128[4], int128):
    local4: int128 = convert(min((free0 % 2**160), convert(convert(argument0, bytes32), uint256)) % 100, int128)
    local5: int128 = convert(convert(convert(argument3, bytes32), uint256) % 100, int128)
    local6: uint256 = min(convert(convert(argument2, bytes32), uint256), min(25582143639915342303610674154198503799191211308604826534299889992858913745565, convert(convert(argument2, bytes32), uint256)))
    local7: address = convert(keccak256(convert(free1, bytes32)), address)
    local8: int128 = 8
    local9: bytes32 = convert(((free2 % 2**64) % 1000 + convert(convert(argument2, bytes32), uint256) % 77), bytes32)
    local10: uint256 = min(((free3 % 2**128) % 1000 + 43831233539069380663052861041283406399406706151000887679354953758252223011891 % 77), max(convert(convert(argument1, bytes32), uint256), convert(convert(argument0, bytes32), uint256)))
    local11: address = convert(keccak256(convert(free4, bytes32)), address)
    return [convert(convert(convert(argument0, bytes32), uint256), bytes32), local9], [convert(local6 % 100, int128), convert(convert(convert(argument3, bytes32), uint256) % 100, int128), local4, convert(local10 % 100, int128)], -(convert(free5, int128) + convert(free5, int128))

@external
@view
def function11_50ddb85b(free0: uint256, free1: uint256, argument0: uint256 = 13) -> (bool[3], bytes32):
    assert free0 > 16452414052559168635, "text 37304359"
    if free1 != argument0:
        raise "text 3485671636"
    return self.var8[(argument0 > 7)], convert(argument0, bytes32)

@external
@pure
def function19_93c364(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, free6: uint256, argument0: String[20]) -> address:
    local1: int128 = -convert(free0, int128)
    local2: int128 = convert(convert(CONSTANT0, uint256) % 100, int128)
    local3: bool = (((free1 % 2**128) % 1000 + ((free2 % 2**160) % 1000 + (free3 % 2**128) % 77) % 77) > 7)
    local4: uint256 = 47638153352100576457228410298830691070339880577091439610112615299207211937922
    local5: address = 0x00CF6f5e259Ca39a402a7EFDbF4Be3Ea5e7FF4d0
    local6: uint256 = (free4 % 2**128)
    local7: bool = ((16633113898741710563683456981190583238081236280223445527861061340221446972766 % 1000 + ((free5 % 2**64) % 1000 + local4 % 77) % 77) > 7)
    local8: uint256 = convert(CONSTANT0, uint256)
    return convert(keccak256(convert(free6, bytes32)), address)

@external
@nonreentrant("other")
def function24_ddbb5bde(free0: uint256):
    self._function24_ddbb5bde(free0)

@external
def __default__():
    log Event1_81d198c8()
