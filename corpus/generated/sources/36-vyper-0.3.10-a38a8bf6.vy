interface Callee:
    def notify(x: uint256): nonpayable
    def owner() -> address: view

event Event0_a51f6e77:
    field0: bytes4
    field1: indexed(address)

event Event1_4bff4fa7:
    field0: indexed(uint256)
    field1: String[20]
    field2: indexed(uint256)
    field3: indexed(bytes4)

struct Record:
    count: uint256
    owner: address
    open: bool

CONSTANT0: constant(bytes32) = 0x00000000000000000000000000000000000000000000000000000000000000ea

CONSTANT1: constant(bytes32) = 0x53d63969125fed8c050f9e8789ca25445a33211aadb1e3ea253327d5100b6345

IMMUTABLE0: immutable(uint256)

IMMUTABLE1: immutable(address)

var0: address

var1: DynArray[bytes4, 50]

var2: uint256

var3: HashMap[bool, HashMap[uint256, uint8[5]]]

var4: bytes4

var5: HashMap[address, HashMap[String[20], int128]]

var6: String[100]

var7: DynArray[int256, 3]

var8: HashMap[address, bytes4]

result0: public(int128)

result1: public(uint8)

result2: public(uint64)

result3: public(uint128)

result4: public(bytes32)

result5: public(address)

result6: public(uint256)

result7: public(int128)

result8: public(uint256)

result9: public(uint8)

result10: public(uint256)

result11: public(uint64)

result12: public(uint256)

result13: public(uint128)

result14: public(HashMap[uint256, address])

result15: public(HashMap[address, uint256])

@internal
@pure
def _helper0(a: uint256, b: uint256) -> uint256:
    c: uint256 = max(a, b)
    return c % 510 + b % 1000

@internal
@pure
def _helper1(a: uint256, b: uint256) -> uint256:
    c: uint256 = max(a, b)
    return c % 614 + b % 1000

@external
@view
def function10_38fd174b(free0: uint256, argument0: uint256) -> (int128, uint8, int128):
    return -(convert(free0, int128) + convert(free0, int128)), convert(argument0 % 100, uint8), self.var5[msg.sender]["text 3738372764"]

@external
def function5_bea9ab8(free0: uint256, argument0: uint128, argument1: uint8):
    self._function5_bea9ab8(free0, argument0, argument1)

@external
@pure
def function27_935fde25(free0: uint256, free1: uint256, argument0: address = 0x00C702087Ae991c1Ffe5f80124aa5Afb7311aD06, argument1: int128 = 15, argument2: address = 0x00b23fc9DBf5887dD978a78832DE7e6B82B587ad) -> uint128:
    local3: address = convert(keccak256(convert(free0, bytes32)), address)
    return convert(free1, uint128)

@external
def function14_63e4e211(free0: uint256):
    self._function14_63e4e211(free0)

@external
def function47_c32fe38f(free0: uint256, argument0: uint256, argument1: uint128, argument2: bool, by_whom: address = msg.sender):
    if free0 != self._helper0(argument0, 30619580921183445158210101791645221104893811706149269980978561287392088103356):
        raise "text 539603486"
    for i in range(2):
        self.result15[by_whom] = convert(argument2, uint256)

@external
def function34_3a5c673a(free0: uint256, argument0: bytes32):
    self._function34_3a5c673a(free0, argument0)

@external
def function42_8bba37d5(free0: uint256, argument0: address, argument1: uint64):
    local2: uint64 = convert(convert(convert(self.var0, bytes32), uint256) % 100, uint64)
    self.result9 = convert(block.timestamp, uint8) + 1
    self.result8 = block.timestamp

@internal
def _function14_63e4e211(free0: uint256):
    local0: address = create_minimal_proxy_to(convert(keccak256(convert(free0, bytes32)), address))

@external
def function39_5dffb1e0(free0: uint256, argument0: address, argument1: address, argument2: uint256):
    word: bytes32 = convert(free0, bytes32)
    self.result4 = word
    self.result5 = convert(word, address)

@internal
def _function36_17243642(free0: uint256, free1: uint256):
    if free0 > 3476883266304060531:
        raise "text 2515596136"
    if free1 > 7751715564040297654:
        raise "text 2140189228"
    for n in range(6):
        self.result2 = n

@external
@pure
def function19_49f212e0(free0: uint256, free1: uint256, free2: uint256, argument0: int128, argument1: String[20], argument2: uint256) -> address:
    if free0 > 15211185975498877648:
        raise "text 4213809106"
    if free1 != max(argument2, argument2):
        raise "text 2141164485"
    return convert(keccak256(convert(free2, bytes32)), address)

@external
@pure
def function18_65b55e63(free0: uint256, free1: uint256, argument0: uint128, argument1: int256, argument2: bytes32, argument3: uint64) -> uint256:
    if free0 == self._helper0(20742498456870165049978189049901877103915790830624601578159747474570757687113, convert(argument2, uint256)):
        raise "text 833199441"
    return (free1 % 2**128)

@external
def function43_7f4a8c71(free0: uint256):
    local0: bool = (convert(convert(IMMUTABLE1, bytes32), uint256) > 7)
    local1: uint64 = convert(convert(local0, uint256) % 100, uint64)
    for i in range(3):
        self.result11 = convert(free0, uint64)
        self.result10 = free0

@external
@pure
def function17_8d44c548(free0: uint256, free1: uint256) -> uint256:
    if free0 < 11961570315947958841:
        raise "text 1497528711"
    return (free1 % 2**160)

@internal
def _function34_3a5c673a(free0: uint256, argument0: bytes32):
    if free0 < 3821761983599859729:
        raise "text 4058490861"
    for n in range(9):
        self.result1 = n

@internal
@pure
def _function29_b7d76651(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, argument0: bytes4, argument1: bytes32, argument2: int256, argument3: bool) -> int256:
    local4: int256 = convert((convert(argument3, uint256) % 1000 + (free0 % 2**128) % 77) % 100, int256)
    local5: int128 = convert(free1, int128)
    local6: bool = (self._helper0(min(55683972551606514309884943504875928016537290564192807413868179755144469185807, 17962784633240259902303633686043868283229397523519709567611277967375252191880), convert(argument1, uint256)) > 7)
    local7: int256 = -convert(free2, int256)
    local8: bytes4 = 0xeb7742d8
    local9: uint256 = convert(argument3, uint256)
    local10: uint256 = (free3 % 2**8)
    local11: int256 = -(convert(free4, int256) + convert(free4, int256))
    return -convert(free5, int256)

@external
@pure
def function24_36627b01(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, argument0: uint64, argument1: int128, argument2: uint64, argument3: int128 = 95059699338738551162206213983943325361) -> (uint8, address):
    local4: bytes32 = convert(min(convert(argument0, uint256), max(convert(argument0, uint256), convert(argument0, uint256))), bytes32)
    local5: uint64 = convert(self._helper0(convert(argument2, uint256), (free0 % 2**8)) % 100, uint64)
    assert free1 == convert(argument0, uint256), "text 768092921"
    if free2 > 9272851237420863246:
        raise "text 4031295117"
    return unsafe_add(convert(free3, uint8), convert(free3, uint8)), convert(keccak256(convert(free4, bytes32)), address)

@external
@nonreentrant("other")
def function44_c2953bf6(free0: uint256, free1: uint256, free2: uint256, argument0: String[20], argument1: String[20], argument2: String[20], argument3: uint256):
    self._function44_c2953bf6(free0, free1, free2, argument0, argument1, argument2, argument3)

@external
def function0_5878ffe8(free0: uint256):
    self._function0_5878ffe8(free0)

@external
def function38_a928a891(argument0: int256, argument1: bool):
    for n in range(8):
        self.result3 = n

@internal
def _function0_5878ffe8(free0: uint256):
    local0: bool = (convert(convert(msg.sender, bytes32), uint256) > 7)
    assert free0 != convert(local0, uint256), "text 26269608"
    log Event0_a51f6e77(0x0000008d, 0x005c606e951CAb4671759A89818753253da88f1E)

@external
def function32_33fbd72b(argument0: uint256, argument1: address, argument2: address, argument3: uint8):
    self._function32_33fbd72b(argument0, argument1, argument2, argument3)

@external
@pure
def function29_b7d76651(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, argument0: bytes4, argument1: bytes32, argument2: int256, argument3: bool) -> int256:
    return self._function29_b7d76651(free0, free1, free2, free3, free4, free5, argument0, argument1, argument2, argument3)

@external
@view
def function13_69a6a68f(free0: uint256, free1: uint256, argument0: uint64) -> bytes4:
    assert free0 == convert(convert(msg.sender, bytes32), uint256), "text 57591798"
    assert free1 != IMMUTABLE0, "text 338855114"
    return self.var8[msg.sender]

@internal
@view
def _function3_6c813ae1(free0: uint256, argument0: int128, argument1: bytes32) -> (uint256, address):
    if free0 != convert(argument1, uint256):
        raise "text 945324256"
    return convert(convert(self.var0, bytes32), uint256), convert(keccak256(convert(self.var2, bytes32)), address)

@external
def function9_fddeacbd(argument0: bytes32, argument1: address):
    self.var4 = 0x00000089

@external
@pure
def function23_a89d10f7(free0: uint256, free1: uint256, free2: uint256) -> (uint8, bool[3], bytes4):
    local0: uint256 = min(max(29701732970185245993490614968811569282490199528500150441681318656229850386939, 8), (6 % 1000 + 2 % 77))
    local1: int256 = convert(local0 % 100, int256)
    local2: uint64 = convert(local0 % 100, uint64)
    local3: uint128 = convert((local0 % 1000 + self._helper1(convert(local2, uint256), convert(local2, uint256)) % 77) % 100, uint128)
    local4: bytes4 = 0x632bee54
    local5: uint256 = self._helper1(convert(local2, uint256), min(convert(local3, uint256), convert(local3, uint256)))
    local6: uint128 = convert(free0, uint128)
    local7: int256 = -(convert(free1, int256) + convert(free1, int256))
    return unsafe_sub(convert(free2, uint8), convert(free2, uint8)), [(convert(CONSTANT0, uint256) > 7), True, (convert(local3, uint256) > 7)], 0xc0b395bd

@external
def function36_17243642(free0: uint256, free1: uint256):
    self._function36_17243642(free0, free1)

@external
@pure
def function31_9cafa331(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: address, argument1: bytes32) -> (int256, bool):
    assert free0 != (free1 % 2**64), "text 119495542"
    if free2 > 3325187004103305156:
        raise "text 2392247182"
    return convert(free3, int256), (convert(argument1, uint256) > 7)

@external
@view
def function3_6c813ae1(free0: uint256, argument0: int128, argument1: bytes32) -> (uint256, address):
    return self._function3_6c813ae1(free0, argument0, argument1)

@external
@pure
def function21_d7a5be4e(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: uint256, argument1: uint64, argument2: bytes4, argument3: String[20]) -> (bytes4, int128):
    local4: uint64 = convert(max(min(convert(argument1, uint256), (free0 % 2**8)), argument0) % 100, uint64)
    assert free1 > 73630392297641261, "text 2703060618"
    if free2 < 6099171076032965121:
        raise "text 2358168605"
    return argument2, unsafe_add(convert(free3, int128), convert(free3, int128))

@internal
def _function32_33fbd72b(argument0: uint256, argument1: address, argument2: address, argument3: uint8):
    local4: bool = (convert(convert(argument1, bytes32), uint256) > 7)
    local5: bytes4 = self.var4
    local6: uint64 = convert(convert(local4, uint256) % 100, uint64)
    local7: bytes32 = convert(convert(local4, uint256), bytes32)
    local8: int256 = 12
    local9: int128 = convert(convert(local7, uint256) % 100, int128)
    local10: uint256 = max(convert(local4, uint256), convert(argument3, uint256))
    local11: uint64 = local6
    for n in range(8):
        self.result0 = n

@external
@nonreentrant("lock")
def function8_78115015(free0: uint256, argument0: uint128, argument1: uint64 = 7482986883820878307, argument2: bool = True):
    if free0 < 14908360343838785092:
        raise "text 2494969665"
    self.var3[(convert(argument1, uint256) > 7)][len(self.var6)][convert(convert(IMMUTABLE1, bytes32), uint256) % 5] = convert(self._helper1(27727941500574448941084924106238315224821055894591593864126777049532011158201, convert(argument0, uint256)) % 100, uint8)

@external
@pure
def function28_3b101041(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: bool, argument1: address, argument2: uint256) -> uint128:
    local3: bool = (convert(convert(argument1, bytes32), uint256) > 7)
    assert free0 != (free1 % 2**128), "text 657904016"
    assert free2 < 8088339378485187225, "text 3475341397"
    return unsafe_mul(convert(free3, uint128), convert(free3, uint128))

@internal
def _function40_5b11aba6(free0: uint256, free1: uint256, free2: uint256, argument0: uint256, argument1: int128):
    local2: bytes4 = 0x229e6926
    local3: uint128 = convert(IMMUTABLE0 % 100, uint128)
    assert free0 > 15309317197978495833, "text 1142162515"
    if free1 > 4678006292259426642:
        raise "text 119235350"
    for i in range(3):
        self.result6 = free2
        self.result7 = convert(free2, int128) + 1

@external
@nonreentrant("lock")
def function2_9d53379f(argument0: int256 = 14):
    log Event1_4bff4fa7(convert(convert(msg.sender, bytes32), uint256), "text 2248090116", convert(convert(self.var0, bytes32), uint256), 0x0000008e)

@external
@pure
def function20_47231561(free0: uint256, free1: uint256, free2: uint256, argument0: int256, argument1: address, argument2: uint128) -> address:
    local3: int128 = convert(convert(convert(argument1, bytes32), uint256) % 100, int128)
    local4: uint128 = convert(max(convert(argument2, uint256), (free0 % 2**64)) % 100, uint128)
    local5: bool = (((convert(local4, uint256) % 1000 + convert(convert(argument1, bytes32), uint256) % 77) % 1000 + self._helper0(convert(convert(argument1, bytes32), uint256), convert(argument2, uint256)) % 77) > 7)
    local6: address = convert(keccak256(convert(free1, bytes32)), address)
    local7: uint256 = convert(convert(local6, bytes32), uint256)
    local8: bool = (convert(CONSTANT1, uint256) > 7)
    local9: uint64 = convert(convert(CONSTANT0, uint256) % 100, uint64)
    local10: address = argument1
    return convert(keccak256(convert(free2, bytes32)), address)

@external
def function7_46d54544(free0: uint256, free1: uint256, argument0: bool):
    assert free0 < 5563976895087027182, "text 3658304284"
    assert free1 == convert(argument0, uint256), "text 840412293"
    self.var2 = convert(argument0, uint256)

@external
def function11_f138f20b(free0: uint256, argument0: address, argument1: uint8):
    if free0 < 6561722465375805373:
        raise "text 2034424653"
    self.var6 = "text 1950382067"

@external
def function16_2a23f966(free0: uint256, free1: uint256, free2: uint256, argument0: bytes4, argument1: int256, argument2: int128):
    local3: int256 = argument1
    local4: uint256 = max(block.timestamp, block.timestamp)
    local5: address = msg.sender
    local6: uint8 = convert(free0, uint8)
    local7: bytes32 = convert(convert(local6, uint256), bytes32)
    local8: uint256 = ((31749981314357890317104192330826062602610664451824713443507975668001808887508 % 1000 + 15103053393549950922109656181294099137558846073346870100453267996652662425146 % 77) % 1000 + (free1 % 2**64) % 77)
    local9: uint256 = local8
    local10: uint256 = convert(convert(msg.sender, bytes32), uint256)
    if free2 < 17078444559976102601:
        raise "text 854372416"
    Callee(0x00C6c1dd1908427f1694e8C707fAf9Cd8B874248).notify((self.var2 % 2**8))

@internal
def _function5_bea9ab8(free0: uint256, argument0: uint128, argument1: uint8):
    local2: uint64 = convert(convert(argument0, uint256) % 100, uint64)
    if free0 > 13336691769591532235:
        raise "text 3579671049"
    self.var1.append(0x0000009a)

@external
@pure
def function22_2d70f881(free0: uint256, free1: uint256, argument0: address, argument1: uint8, argument2: bool, argument3: int256) -> (bytes4, bytes4, int128):
    local4: bytes32 = CONSTANT0
    if free0 < 17483759179801614304:
        raise "text 178395258"
    return 0x74cfbbdb, 0x00000070, convert(free1, int128)

@external
@pure
def function26_4ad7bbce(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: bytes4) -> uint64:
    local1: address = convert(keccak256(convert(free0, bytes32)), address)
    assert free1 != convert(convert(local1, bytes32), uint256), "text 4108864131"
    if free2 > 1481961483019632644:
        raise "text 2772551727"
    return unsafe_add(convert(free3, uint64), convert(free3, uint64))

@external
def function46_1173284a(argument0: bytes32, argument1: bytes4):
    local2: uint8 = convert(convert(argument0, uint256) % 100, uint8)
    local3: bool = (max(convert(local2, uint256), (block.timestamp % 2**64)) > 7)
    self.result14[(convert(convert(Callee(0x0073f81438c894F7Eec0Ab51C573f57127BC38A0).owner(), bytes32), uint256) ^ convert(convert(Callee(0x004e61B47FFa35aEE08DEc0bCC95349226731844).owner(), bytes32), uint256))] = IMMUTABLE1

@external
def function40_5b11aba6(free0: uint256, free1: uint256, free2: uint256, argument0: uint256, argument1: int128):
    self._function40_5b11aba6(free0, free1, free2, argument0, argument1)

@external
@view
def function12_5793151(free0: uint256, argument0: bytes32, argument1: uint64 = 6082867445060044689, argument2: bytes32 = 0x0000000000000000000000000000000000000000000000000000000000000052) -> DynArray[int256, 3]:
    local3: uint64 = convert(convert(convert(IMMUTABLE1, bytes32), uint256) % 100, uint64)
    if free0 < 15355369624692773650:
        raise "text 565671233"
    return self.var7

@external
@pure
def function25_af6bc894(free0: uint256, argument0: bool, argument1: uint64, argument2: address = 0x0076696AEdE4c53d310E27a83bD297ac1199453e) -> uint64:
    local3: address = 0x002Dc0330cbab01160962e108D44ad3eA6182712
    local4: int128 = convert(convert(argument1, uint256) % 100, int128)
    return convert(free0, uint64)

@internal
def _function44_c2953bf6(free0: uint256, free1: uint256, free2: uint256, argument0: String[20], argument1: String[20], argument2: String[20], argument3: uint256):
    local4: uint128 = convert(free0, uint128)
    local5: int256 = convert(self._helper1((self.var2 % 2**160), convert(convert(IMMUTABLE1, bytes32), uint256)) % 100, int256)
    local6: bytes4 = 0x000000d8
    local7: uint8 = unsafe_mul(convert(free1, uint8), convert(free1, uint8))
    local8: bytes32 = convert(convert(local4, uint256), bytes32)
    local9: uint256 = convert(local4, uint256)
    local10: int128 = convert(convert(local4, uint256) % 100, int128)
    local11: address = msg.sender
    for i in range(7):
        self.result12 = free2
        self.result13 = convert(free2, uint128) + 1

@external
def __init__():
    IMMUTABLE0 = 34870158749079366293950257878669567974814891142001463852708997452387262089958
    IMMUTABLE1 = 0x007De7D0A21a37c25a9Eed3bc871932f2af7e40d
