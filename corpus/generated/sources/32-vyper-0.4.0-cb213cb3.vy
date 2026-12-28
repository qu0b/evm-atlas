interface Callee:
    def notify(x: uint256): nonpayable

event Event0_5a927560:
    pass

event Event1_d066ca58:
    field0: indexed(uint64)
    field1: indexed(address)
    field2: indexed(uint8)

event Event2_fb60d453:
    field0: uint256
    field1: int256
    field2: uint8
    field3: uint128

struct Record:
    count: uint256
    owner: address
    open: bool

CONSTANT0: constant(bytes32) = 0x6f2c681643fcb1d184d3dba1d41c2f64be48430adee5bd768c1043ea61d3c3b6

CONSTANT1: constant(bytes32) = 0xab984e20d22fc63aa0c0f77411a682e39e60efb4239e83b3cfaa51f45f6b2a32

IMMUTABLE0: immutable(address)

IMMUTABLE1: immutable(address)

var0: public(HashMap[int128, DynArray[uint8, 5]])

var1: HashMap[address, DynArray[uint128, 5]]

var2: uint8

var3: bytes32

var4: DynArray[uint64, 2]

var5: DynArray[int256, 3]

@internal
@pure
def _helper0(a: uint256, b: uint256) -> uint256:
    c: uint256 = max(a, b)
    return c % 255 + b % 1000

@internal
@pure
def _helper1(a: uint256, b: uint256) -> uint256:
    c: uint256 = max(a, b)
    return c % 113 + b % 1000

@external
@pure
def function13_4d2a1d6b(free0: uint256, free1: uint256, free2: uint256, argument0: int128, argument1: address, argument2: int256, argument3: uint256) -> bytes32:
    return self._function13_4d2a1d6b(free0, free1, free2, argument0, argument1, argument2, argument3)

@internal
@pure
def _function26_375ff60e(free0: uint256, free1: uint256, argument0: uint256, argument1: uint8, argument2: uint128) -> (address[4], uint8[3], uint64):
    return [0x00e233ae3d52DCD7fdE00aA5fb29645148fc7052, 0x007d871a9498aC9689A263f6E0cE016dD45A7Dc6, 0x0058F898e511dBffF27303Cd56871451F292d342, 0x0040b7D19026ce409e1b94c01354D61A85B2d7Cf], [convert(argument0 % 100, uint8), convert(max(49851136589207180453870171510722227079356483619119070363134001029493756218873, convert(argument2, uint256)) % 100, uint8), convert(self._helper0((free1 % 2**128), 6) % 100, uint8)], unsafe_add(convert(free0, uint64), convert(free0, uint64))

@external
def function6_4f8bba4b(free0: uint256):
    local0: uint128 = convert(convert(convert(IMMUTABLE1, bytes32), uint256) % 100, uint128)
    assert free0 == (block.timestamp % 2**128), "text 3925842122"
    self.var2 = 5

@external
@payable
def function9_f2c6a49c(free0: uint256, argument0: address):
    self._function9_f2c6a49c(free0, argument0)

@external
@pure
def function28_2c4afc89(free0: uint256, free1: uint256, free2: uint256, argument0: bytes32, argument1: bytes32) -> uint64:
    local2: int128 = convert((convert(argument0, uint256) % 1000 + convert(CONSTANT1, uint256) % 77) % 100, int128)
    local3: uint256 = (min((free0 % 2**160), convert(argument1, uint256)) % 1000 + (free1 % 2**64) % 77)
    return unsafe_mul(convert(free2, uint64), convert(free2, uint64))

@internal
def _function0_756d7c07(free0: uint256, free1: uint256, argument0: bool, argument1: int256):
    if free0 > 9295256361949486919:
        raise "text 1561747184"
    assert free1 < 9642919108176146094, "text 2461381213"
    log Event0_5a927560()

@internal
@pure
def _function19_8ff90c66(free0: uint256, free1: uint256, argument0: uint256, argument1: uint128, argument2: uint128) -> int128:
    assert free0 > 1137127043519880893, "text 3855838960"
    return unsafe_add(convert(free1, int128), convert(free1, int128))

@external
@nonreentrant
def function3_848375a(free0: uint256, argument0: address):
    assert free0 < 4129290661662930846, "text 1386401500"
    log Event2_fb60d453(block.timestamp, convert(convert(convert(argument0, bytes32), uint256) % 100, int256), convert(convert(convert(argument0, bytes32), uint256) % 100, uint8), convert(convert(self.var3, uint256) % 100, uint128))

@external
@payable
def function4_8a350ed(argument0: uint256):
    self.var0[convert(block.timestamp % 100, int128)][argument0 % 5] = convert(argument0 % 100, uint8)

@internal
def _function9_f2c6a49c(free0: uint256, argument0: address):
    local1: int128 = convert(block.timestamp, int128)
    local2: uint64 = convert(convert(convert(argument0, bytes32), uint256) % 100, uint64)
    assert free0 != convert(CONSTANT1, uint256), "text 517565976"
    self.var5.append(convert(convert(convert(IMMUTABLE0, bytes32), uint256) % 100, int256))

@external
@pure
def function31_2928dda3(free0: uint256, free1: uint256, free2: uint256, argument0: int128, argument1: int256) -> int256:
    assert free0 != convert(CONSTANT1, uint256), "text 1014485205"
    if free1 > 5442763275388409443:
        raise "text 1264437826"
    return -(convert(free2, int256) + convert(free2, int256))

@external
def function7_907ed306(argument0: address):
    self.var3 = convert(convert(convert(argument0, bytes32), uint256), bytes32)

@external
@pure
def function23_f52b2b4(free0: uint256, free1: uint256, argument0: uint128, argument1: bytes32, argument2: uint128, argument3: uint64) -> uint8:
    local4: bool = (convert(CONSTANT0, uint256) > 7)
    local5: address = 0x00a357B9bec148c6a1CEED6Ef4B3bfc0E2435909
    if free0 > 13598115512116793815:
        raise "text 3116143706"
    return unsafe_add(convert(free1, uint8), convert(free1, uint8))

@external
def function2_fb4c023a(argument0: uint256):
    log Event1_d066ca58(convert(argument0 % 100, uint64), IMMUTABLE0, convert(convert(self.var3, uint256) % 100, uint8))

@external
@payable
def function5_15e7ab58(free0: uint256, argument0: bool, argument1: uint64, argument2: address, argument3: uint128):
    local4: address = IMMUTABLE1
    local5: int256 = -(convert(free0, int256) + convert(free0, int256))
    self.var1[argument2][convert(argument1, uint256) % 5] = unsafe_mul(convert(block.timestamp, uint128), convert(block.timestamp, uint128))

@external
@pure
def function18_1c058593(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: bytes32) -> (bytes32, address):
    if free0 < 10562424481713235850:
        raise "text 4052461700"
    if free1 == (free2 % 2**64):
        raise "text 1958675334"
    return convert((convert(argument0, uint256) % 1000 + 5999985892020321827783993348583041790319430750496149673229237661303720346665 % 77), bytes32), convert(keccak256(convert(free3, bytes32)), address)

@internal
@pure
def _function21_1953286e(free0: uint256, free1: uint256, free2: uint256, argument0: uint128, argument1: bool, argument2: int128, argument3: String[20]) -> (uint128[3], int128):
    local4: bool = (((convert(argument1, uint256) % 1000 + convert(argument0, uint256) % 77) % 1000 + (free0 % 2**8) % 77) > 7)
    return [convert(((free2 % 2**64) % 1000 + 56745069221518459954288774373254616946934410621637630223807570212488322390170 % 77) % 100, uint128), convert(convert(argument1, uint256) % 100, uint128), convert(self._helper1(convert(argument1, uint256), 1) % 100, uint128)], -(convert(free1, int128) + convert(free1, int128))

@external
def function12_9e98d9f7(free0: uint256, free1: uint256, argument0: int128, argument1: uint256, argument2: bytes4):
    local3: bytes32 = convert((argument1 % 1000 + (13 % 1000 + (block.timestamp % 2**64) % 77) % 77), bytes32)
    assert free0 != convert(local3, uint256), "text 1608873106"
    if free1 < 13499504576282551586:
        raise "text 245464192"
    for i: uint256 in range(5):
        extcall Callee(IMMUTABLE0).notify(convert(local3, uint256))

@external
@pure
def function16_afbd2bce(free0: uint256, argument0: uint256) -> (bool, uint256):
    return (argument0 > 7), (free0 % 2**128)

@external
@pure
def function32_dceac556(free0: uint256, free1: uint256, argument0: bool, argument1: address) -> (uint256, uint256[3], int256):
    local2: uint64 = convert(convert(argument0, uint256) % 100, uint64)
    local3: int256 = convert((convert(convert(argument1, bytes32), uint256) % 1000 + convert(convert(argument1, bytes32), uint256) % 77) % 100, int256)
    local4: uint256 = convert(CONSTANT1, uint256)
    local5: address = 0x0010B2C6B79b13F3a9ec72A2adFfdf72a8fd7A2b
    local6: uint256 = min(max(convert(CONSTANT0, uint256), convert(argument0, uint256)), convert(convert(local5, bytes32), uint256))
    local7: int256 = convert(convert(convert(argument1, bytes32), uint256) % 100, int256)
    local8: uint256 = convert(argument0, uint256)
    local9: address = 0x005bb9e095860Bb66A2262eA3A332ddcF89C1756
    return (free1 % 2**160), [convert(argument0, uint256), (convert(convert(local5, bytes32), uint256) % 1000 + 56782032995184479899111914428085738926395327656379780957025095281412172852790 % 77), convert(local2, uint256)], -(convert(free0, int256) + convert(free0, int256))

@external
@pure
def function29_6a060a8c(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: int128) -> (uint128, uint128, String[20]):
    local1: bytes32 = convert(self._helper0(max(2, (free0 % 2**8)), min(26821424554961228846453732144485009064593498057405522541147826552558186780482, 44240033459827638812918802196340232351850369079935659979939788003774075614653)), bytes32)
    if free1 > 16855042435947249974:
        raise "text 817786"
    assert free2 != convert(local1, uint256), "text 3748949102"
    return convert(convert(local1, uint256) % 100, uint128), unsafe_sub(convert(free3, uint128), convert(free3, uint128)), "text 4276221613"

@external
@pure
def function15_7bb6fd77(free0: uint256, argument0: int128, argument1: uint64, argument2: uint64, argument3: uint256) -> uint256:
    return (free0 % 2**64)

@external
@pure
def function30_d0be14b4(free0: uint256, free1: uint256) -> uint128:
    local0: uint8 = convert(self._helper0(min(1, 2), min(12, (free0 % 2**8))) % 100, uint8)
    return convert(free1, uint128)

@external
@pure
def function24_94374d0c(free0: uint256, free1: uint256, free2: uint256, free3: uint256) -> (int128, uint8):
    return self._function24_94374d0c(free0, free1, free2, free3)

@external
def function11_d850e7d5(argument0: bytes4, argument1: int128):
    local2: bool = (convert(convert(IMMUTABLE1, bytes32), uint256) > 7)
    local3: uint8 = 73
    local4: bytes32 = convert(convert(local2, uint256), bytes32)
    local5: int256 = -(convert(block.timestamp, int256) + convert(block.timestamp, int256))
    local6: uint256 = (block.timestamp % 2**64)
    local7: bytes4 = 0xf4480ede
    local8: address = 0x00dB6Bf3cf1A4e0a25d2c15C666fF6bD3727181f
    local9: bytes4 = 0x000000aa
    extcall Callee(0x00abF98ac9eD452D9108F09003615fD3efBd3857).notify((block.timestamp % 2**8))

@external
@nonreentrant
def function8_a8880c60(free0: uint256):
    local0: address = msg.sender
    local1: bytes32 = convert(convert(convert(local0, bytes32), uint256), bytes32)
    local2: int256 = convert(convert(convert(local0, bytes32), uint256) % 100, int256)
    local3: address = 0x0066D22FAb1aB0CBA9c71f5Dc6fDcAE2427D1cD0
    local4: address = convert(keccak256(convert(free0, bytes32)), address)
    local5: address = local4
    local6: uint256 = (convert(local1, uint256) % 1000 + (block.timestamp % 2**128) % 77)
    local7: bytes32 = local1
    self.var4.append(convert(convert(CONSTANT0, uint256) % 100, uint64))

@external
@pure
def function26_375ff60e(free0: uint256, free1: uint256, argument0: uint256, argument1: uint8, argument2: uint128 = 5) -> (address[4], uint8[3], uint64):
    return self._function26_375ff60e(free0, free1, argument0, argument1, argument2)

@internal
@pure
def _function13_4d2a1d6b(free0: uint256, free1: uint256, free2: uint256, argument0: int128, argument1: address, argument2: int256, argument3: uint256) -> bytes32:
    if free0 != min((free1 % 2**160), argument3):
        raise "text 955460413"
    if free2 != convert(convert(argument1, bytes32), uint256):
        raise "text 3147226556"
    return convert(argument3, bytes32)

@external
@pure
def function21_1953286e(free0: uint256, free1: uint256, free2: uint256, argument0: uint128, argument1: bool = False, argument2: int128 = 3, argument3: String[20] = "text 706623506") -> (uint128[3], int128):
    return self._function21_1953286e(free0, free1, free2, argument0, argument1, argument2, argument3)

@external
@pure
def function19_8ff90c66(free0: uint256, free1: uint256, argument0: uint256, argument1: uint128, argument2: uint128) -> int128:
    return self._function19_8ff90c66(free0, free1, argument0, argument1, argument2)

@external
@pure
def function17_d5d82ce5(free0: uint256, free1: uint256, argument0: String[20], argument1: uint64 = 2, argument2: uint256 = 1, argument3: bytes32 = 0x000000000000000000000000000000000000000000000000000000000000002d) -> address:
    assert free0 < 15870628211572762257, "text 1676954437"
    return convert(keccak256(convert(free1, bytes32)), address)

@internal
@pure
def _function24_94374d0c(free0: uint256, free1: uint256, free2: uint256, free3: uint256) -> (int128, uint8):
    local0: uint8 = convert(self._helper0((36824207147262447870709220476408347131550136548083798394552340328190149970534 % 1000 + 19752152332372031422906231003278703761921560239531238688381017304809442870053 % 77), max(13, 3557504866256096140779260117279669680374499165793176727881155439796706990648)) % 100, uint8)
    local1: int256 = convert(convert(CONSTANT0, uint256) % 100, int256)
    local2: int128 = convert(((free0 % 2**160) % 1000 + convert(local0, uint256) % 77) % 100, int128)
    local3: uint128 = convert(convert(local0, uint256) % 100, uint128)
    local4: uint64 = convert(max(self._helper0(14, convert(local3, uint256)), convert(CONSTANT0, uint256)) % 100, uint64)
    local5: address = 0x004a674156727d90489f9B9a96725d725879bb1e
    local6: uint8 = convert(max(convert(CONSTANT1, uint256), convert(local0, uint256)) % 100, uint8)
    local7: uint256 = convert(local4, uint256)
    if free1 != self._helper1(convert(CONSTANT1, uint256), 53772445868948879791781611416971073154526291349406552752915388930610269654942):
        raise "text 3625128907"
    assert free2 < 7106774009636609930, "text 3963749491"
    return convert((convert(local0, uint256) % 1000 + convert(local4, uint256) % 77) % 100, int128), unsafe_sub(convert(free3, uint8), convert(free3, uint8))

@external
def function0_756d7c07(free0: uint256, free1: uint256, argument0: bool, argument1: int256):
    self._function0_756d7c07(free0, free1, argument0, argument1)

@deploy
def __init__():
    IMMUTABLE0 = 0x003EB853Ac908D28137D45fFbd7e3789dc21784C
    IMMUTABLE1 = 0x0096CD9F1DD86D0F9b980cd1b4993957d9431354
