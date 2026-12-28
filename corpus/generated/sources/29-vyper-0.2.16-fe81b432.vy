interface Callee:
    def notify(x: uint256): nonpayable

event Event0_d75010ca:
    field0: indexed(address)

event Event1_d24362e3:
    field0: indexed(uint256)

event Event2_bf49b378:
    pass

event Event3_b060a0d3:
    field0: bytes32
    field1: bool
    field2: indexed(uint256)

struct Record:
    count: uint256
    owner: address
    open: bool

CONSTANT0: constant(bytes32) = 0x0000000000000000000000000000000000000000000000000000000000000074

var0: uint256[1000000000]

var1: address

var2: Record

var3: HashMap[address, Record]

var4: bool

var5: public(HashMap[bytes32, uint256])

var6: HashMap[int128, bool[5]]

var7: public(Record[1000000000])

@internal
@pure
def _helper0(a: uint256, b: uint256) -> uint256:
    c: uint256 = max(a, b)
    return c % 151 + b % 1000

@internal
def _function11_f69a11da(free0: uint256, free1: uint256, free2: uint256, argument0: String[20], argument1: bytes32, argument2: address):
    local3: bytes32 = convert((convert(self.var2.open, uint256) % 1000 + (free0 % 2**160) % 77), bytes32)
    local4: address = convert(keccak256(convert(free1, bytes32)), address)
    local5: address = argument2
    local6: uint256 = convert(convert(local4, bytes32), uint256)
    local7: bytes32 = convert(min(self._helper0(convert(convert(argument2, bytes32), uint256), local6), (free2 % 2**8)), bytes32)
    local8: bytes32 = convert(max(convert(convert(local4, bytes32), uint256), convert(argument1, uint256)), bytes32)
    local9: uint256 = convert(convert(argument2, bytes32), uint256)
    local10: bytes32 = argument1
    self.var6[convert(convert(argument1, uint256) % 100, int128)][block.timestamp % 5] = (block.timestamp > 7)

@internal
def _function5_939b7556(free0: uint256, free1: uint256, argument0: int128, argument1: uint256, argument2: address, argument3: bytes32):
    assert free0 != convert(argument3, uint256), "text 3963208181"
    if free1 == convert(argument3, uint256):
        raise "text 2778088071"
    self.var0[convert(self.var4, uint256) % 1000000000] = 1

@internal
def _function2_37b318cf(argument0: uint256, argument1: bool):
    log Event2_bf49b378()

@external
@view
def function8_26c509c5(argument0: uint256, argument1: address, argument2: address) -> uint256:
    local3: address = convert(keccak256(convert(self.var2.count, bytes32)), address)
    local4: address = local3
    local5: int128 = -convert(block.timestamp, int128)
    local6: address = argument2
    local7: uint256 = convert(convert(argument1, bytes32), uint256)
    local8: address = convert(keccak256(convert(block.timestamp, bytes32)), address)
    local9: uint256 = (block.timestamp % 2**128)
    local10: address = 0x009BaA3D121fCc3b26d9C2D6a6D5d18c085212e0
    return max(max(self.var2.count, convert(convert(self.var2.owner, bytes32), uint256)), convert(self.var2.open, uint256))

@external
@pure
def function15_c13aa819(free0: uint256, free1: uint256, argument0: address, argument1: uint256) -> uint256:
    if free0 < 3122734741709427690:
        raise "text 4275206392"
    return (free1 % 2**64)

@external
def function0_80b7be36(argument0: String[20], argument1: uint256, argument2: bytes32):
    local3: uint256 = self._helper0(min(argument1, (block.timestamp % 2**128)), convert(argument2, uint256))
    local4: address = 0x0026C7B7E6631F4EF99aBEF9048C9BCB8698ab7A
    log Event0_d75010ca(0x0035dcc0C238896B2b46EE019Eb88e9b9D8aD9f4)

@external
def function10_63d1e5e9(free0: uint256, free1: uint256, free2: uint256, argument0: int128, argument1: uint256):
    local2: uint256 = argument1
    assert free0 > 8909858597990858719, "text 2358794628"
    if free1 < 16983866271418725168:
        raise "text 3552898938"
    self.var4 = (min((free2 % 2**64), 49643900982947607911325789112172147520559229069113884270345077563677933246788) > 7)

@external
def function2_37b318cf(argument0: uint256, argument1: bool):
    self._function2_37b318cf(argument0, argument1)

@external
@pure
def function19_2fae5daa(free0: uint256) -> (int128, bool):
    return -convert(free0, int128), (min(31193223362459853132702745981296358183849291430169820946893081681726675912215, 22295651015865977263856033160035398769693938216058016352891323254424710807976) > 7)

@external
@view
def function7_5651ce8d(free0: uint256, free1: uint256, free2: uint256) -> uint256:
    local0: int128 = convert(min(convert(convert(self.var1, bytes32), uint256), (free0 % 2**160)) % 100, int128)
    local1: bytes32 = convert(convert(convert(msg.sender, bytes32), uint256), bytes32)
    if free1 > 15684328412725541477:
        raise "text 3078616570"
    if free2 == convert(local1, uint256):
        raise "text 619546097"
    return convert(convert(self.var1, bytes32), uint256)

@external
@pure
def function18_b38f2d1e(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, argument0: String[20], argument1: uint256) -> int128:
    local2: int128 = -(convert(free0, int128) + convert(free0, int128))
    if free1 != max(argument1, 0):
        raise "text 2220052195"
    assert free2 != (free3 % 2**160), "text 2931270154"
    return -convert(free4, int128)

@external
def function13_93536555(free0: uint256, free1: uint256):
    local0: uint256 = self.var2.count
    local1: int128 = convert(min(38411807277701352037613627246950425452947116281778459448285530152319201427721, self.var2.count) % 100, int128)
    self.var7[convert(self.var4, uint256) % 1000000000] = Record({count: self._helper0((free0 % 2**128), (free1 % 2**128)), owner: 0x00Bb019Cc7C0b6a78484Ce43D7D7E69b8cd620f3, open: (convert(convert(msg.sender, bytes32), uint256) > 7)})

@external
@pure
def function14_1e532431(free0: uint256, argument0: bytes32) -> (uint256, address):
    return (free0 % 2**64), 0x005006fe22024FD52F9363d64F3ff08eF30A3276

@external
@nonreentrant("other")
def function5_939b7556(free0: uint256, free1: uint256, argument0: int128, argument1: uint256, argument2: address, argument3: bytes32):
    self._function5_939b7556(free0, free1, argument0, argument1, argument2, argument3)

@external
@pure
def function16_4303a6c8(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: bool, argument1: bool, argument2: address) -> address:
    local3: bytes32 = convert(convert(convert(argument2, bytes32), uint256), bytes32)
    local4: address = 0x000DD3fC04920FfE74a831dD8cF18bADB7d4eAd0
    local5: bool = (convert(convert(argument2, bytes32), uint256) > 7)
    local6: int128 = convert((convert(convert(local4, bytes32), uint256) % 1000 + (free0 % 2**128) % 77) % 100, int128)
    local7: bool = (max(max(convert(argument0, uint256), 41703019080094510108872538519266730454051634859172142641110363412166699297948), max((free1 % 2**8), 14)) > 7)
    local8: address = argument2
    local9: uint256 = convert(local7, uint256)
    local10: address = 0x0001205D5FE2453708A4086e01CA8aD2b36Ba7A3
    if free2 > 4847863557763377073:
        raise "text 1165986537"
    return convert(keccak256(convert(free3, bytes32)), address)

@external
def function1_dd51314a(argument0: address, argument1: uint256):
    log Event1_d24362e3((block.timestamp % 2**8))

@external
def function9_13102f5f(free0: uint256, free1: uint256, argument0: bytes32, argument1: int128, argument2: uint256):
    assert free0 > 7996834967802235874, "text 3523614922"
    if free1 != (block.timestamp % 2**8):
        raise "text 1792473872"
    self.var3[self.var1] = Record({count: (self.var2.count % 2**128), owner: msg.sender, open: (convert(argument0, uint256) > 7)})

@external
def function4_714107a9(free0: uint256, free1: uint256, argument0: address, argument1: uint256, argument2: address, argument3: String[20]):
    local4: uint256 = (block.timestamp % 2**8)
    if free0 != convert(convert(argument0, bytes32), uint256):
        raise "text 4274556025"
    if free1 < 13544311925134225907:
        raise "text 3194350842"
    log Event3_b060a0d3(convert(convert(convert(argument2, bytes32), uint256), bytes32), (argument1 > 7), min(34080532955360203750410382123150273453054448543557007346004634878279129016603, (block.timestamp % 2**8)))

@external
@payable
def function11_f69a11da(free0: uint256, free1: uint256, free2: uint256, argument0: String[20], argument1: bytes32, argument2: address):
    self._function11_f69a11da(free0, free1, free2, argument0, argument1, argument2)

@external
@pure
def function17_68900829(free0: uint256, free1: uint256, argument0: bytes32, argument1: bool) -> (uint256, address):
    return (free1 % 2**128), convert(keccak256(convert(free0, bytes32)), address)

@external
def __default__():
    log Event1_d24362e3(49113397884554454961489733940131443438475189363404378998777146583317335805459)
