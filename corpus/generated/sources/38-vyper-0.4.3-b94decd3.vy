interface Callee:
    def notify(x: uint256): nonpayable
    def owner() -> address: view

event Event0_2f264584:
    field0: indexed(int128)
    field1: indexed(bool)
    field2: indexed(bytes4)

struct Record:
    count: uint256
    owner: address
    open: bool

CONSTANT0: constant(bytes32) = 0x010c18152e1a7e6dca270b831e67174f270ddfee8758f20a97cc9996645d6fc6

CONSTANT1: constant(bytes32) = 0x89f4f933b5cd8728cfa5a1210f706eba5a1aa42cb8818d22b3fe62674b088cd4

var0: public(HashMap[bytes32, String[40]])

var1: HashMap[bool, bytes32[1000000000]]

var2: HashMap[bool, DynArray[bytes4, 50]]

var3: DynArray[uint256, 50]

var4: HashMap[address, HashMap[String[20], uint128[1000000000]]]

var5: public(HashMap[bool, bytes4])

var6: uint64[3]

var7: HashMap[bytes32, Record[1000000000]]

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

result14: public(uint256)

result15: public(HashMap[address, uint256])

@internal
@pure
def _helper0(a: uint256, b: uint256) -> uint256:
    c: uint256 = max(a, b)
    return c % 796 + b % 1000

@external
@pure
def function13_834ff5e(free0: uint256, free1: uint256, free2: uint256, argument0: int256, argument1: String[20], argument2: bytes4, argument3: bytes4) -> address:
    local4: bool = (min((free0 % 2**128), (17937823547361668059411519081075461796017047258966331278733521959131901256066 % 1000 + 17638493266738204327139140766964026121600749001647387252271649861514387604888 % 77)) > 7)
    if free1 == convert(local4, uint256):
        raise "text 757031199"
    return convert(keccak256(convert(free2, bytes32)), address)

@external
def function40_6cc96af6(argument0: address, by_whom: address = msg.sender):
    local2: address = 0x0088e71Edd963fA3DDB84d369b8060e22eC4101b
    local3: uint64 = convert(block.timestamp, uint64)
    local4: uint64 = convert(block.timestamp, uint64)
    local5: int256 = -convert(block.timestamp, int256)
    local6: bytes32 = convert(convert(convert(argument0, bytes32), uint256), bytes32)
    local7: int256 = convert(min((block.timestamp % 2**160), (block.timestamp % 2**8)) % 100, int256)
    local8: uint64 = convert(convert(convert(local2, bytes32), uint256) % 100, uint64)
    local9: int256 = local7
    self.result15[by_whom] = convert(local6, uint256)

@external
@pure
def function14_cb4d4c03(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: uint8, argument1: int256, argument2: address, argument3: uint64) -> int128:
    assert free0 != ((free1 % 2**64) % 1000 + convert(argument0, uint256) % 77), "text 1896734242"
    assert free2 != convert(argument3, uint256), "text 945000990"
    return unsafe_sub(convert(free3, int128), convert(free3, int128))

@external
@pure
def function10_42abc6da(free0: uint256, argument0: bytes32, argument1: uint8, argument2: bool, argument3: bytes32) -> uint256:
    return (free0 % 2**64)

@external
def function35_7b2a7914(free0: uint256, free1: uint256, argument0: uint8, argument1: uint8, argument2: uint128, argument3: uint8):
    self._function35_7b2a7914(free0, free1, argument0, argument1, argument2, argument3)

@external
@nonreentrant
def function28_99a89999(free0: uint256, free1: uint256, free2: uint256, argument0: address, argument1: uint128, argument2: uint256, argument3: bool):
    self._function28_99a89999(free0, free1, free2, argument0, argument1, argument2, argument3)

@external
def function37_7461cf61(free0: uint256, argument0: uint256, argument1: address = 0x009C7e115121D161bb08C61fCc882B5347556D91, argument2: int256 = 4):
    word: uint256 = block.timestamp
    self.result13 = convert(word, uint128)
    self.result12 = word

@internal
@pure
def _function23_21f2cca9(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: int128, argument1: address, argument2: bool, argument3: uint256) -> uint128:
    local4: int128 = unsafe_add(convert(free0, int128), convert(free0, int128))
    local5: bytes32 = CONSTANT0
    local6: uint8 = convert(min(self._helper0(3, convert(argument2, uint256)), convert(convert(argument1, bytes32), uint256)) % 100, uint8)
    local7: int256 = convert(self._helper0((free1 % 2**64), (free2 % 2**8)) % 100, int256)
    local8: bytes32 = convert(convert(argument2, uint256), bytes32)
    local9: bool = argument2
    local10: address = 0x001B6CbE6507773f0c5F374b29AbA2B88375F6ad
    local11: bytes4 = 0x000000d8
    return convert(free3, uint128)

@external
@pure
def function23_21f2cca9(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: int128 = 11, argument1: address = 0x005CEf7E5fD8edD2E20Ca6193F2b0f542561b6c9, argument2: bool = True, argument3: uint256 = 17781924284551030196243095672983040144831420225916688814418415895691840832605) -> uint128:
    return self._function23_21f2cca9(free0, free1, free2, free3, argument0, argument1, argument2, argument3)

@external
@pure
def function19_68a80f8b(free0: uint256, free1: uint256) -> (int128, uint64, Record):
    return self._function19_68a80f8b(free0, free1)

@external
def function3_e454fe05(free0: uint256, argument0: bytes4, argument1: uint128 = 9, argument2: uint256 = 1, argument3: int256 = 5):
    local4: int128 = convert(convert(argument1, uint256) % 100, int128)
    local5: uint64 = convert(block.timestamp, uint64)
    assert free0 == convert(CONSTANT0, uint256), "text 1590206481"
    self.var2[(argument2 > 7)][convert(argument1, uint256) % 50] = argument0

@external
def function8_d8429bc1(free0: uint256, argument0: String[20] = "text 4219329493"):
    local1: int128 = convert(block.timestamp, int128)
    local2: uint64 = convert(((block.timestamp % 2**8) % 1000 + block.timestamp % 77) % 100, uint64)
    if free0 < 15268911395162322833:
        raise "text 899013375"
    self.var6[convert(convert(msg.sender, bytes32), uint256) % 3] = convert(max(convert(local2, uint256), convert(local2, uint256)) % 100, uint64)

@external
@pure
def function15_fa7f3279(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: uint128, argument1: bytes32) -> (int128, uint8, bool):
    return self._function15_fa7f3279(free0, free1, free2, free3, argument0, argument1)

@external
def function30_7c0e6c7(argument0: int256, argument1: address, argument2: address):
    local3: bytes32 = convert(convert(convert(argument2, bytes32), uint256), bytes32)
    for n: uint64 in range(4):
        self.result2 = n

@external
@pure
def function17_fa9bc03a(free0: uint256, argument0: uint64, argument1: bytes4, argument2: uint256) -> (bytes32, uint8):
    local3: address = 0x009F87fbCeF602b4053876c1001b705325ef4618
    local4: address = 0x002cFCd1C724C2E1288AC03269f02feFaEc4A7F5
    return convert(convert(convert(local3, bytes32), uint256), bytes32), convert(free0, uint8)

@external
@view
def function2_9b53d040(free0: uint256, argument0: int128, argument1: uint256) -> (address, uint256):
    local2: bool = (argument1 > 7)
    local3: bytes32 = convert(convert(local2, uint256), bytes32)
    local4: int128 = convert(convert(CONSTANT0, uint256) % 100, int128)
    local5: uint256 = convert(local2, uint256)
    local6: bytes4 = 0x0000001f
    local7: uint256 = (block.timestamp % 2**160)
    local8: uint256 = convert(local2, uint256)
    local9: address = msg.sender
    if free0 != convert(CONSTANT0, uint256):
        raise "text 1531002928"
    return 0x00D4988f1F4b314605537B980f4fC2B750627B6E, convert(self.var1[(argument1 > 7)][argument1 % 1000000000], uint256)

@external
def function27_cf68194b(argument0: uint128, argument1: String[20], argument2: uint8):
    local3: uint128 = convert(min(block.timestamp, max(18853564011610485972754639159554344752535186244332408242104446378481688954590, 36509551255613715497344917965595857193480452391280403798415620360273192818441)) % 100, uint128)
    local4: int128 = convert(convert(local3, uint256) % 100, int128)
    local5: uint64 = 11
    local6: uint128 = argument0
    local7: bytes32 = convert(convert(convert(msg.sender, bytes32), uint256), bytes32)
    local8: bool = (convert(local3, uint256) > 7)
    local9: uint256 = max(convert(convert(msg.sender, bytes32), uint256), 9)
    local10: uint256 = convert(argument0, uint256)
    for i: uint256 in range(5):
        for n: int128 in range(6):
            self.result0 = n

@external
@pure
def function21_c4697758(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, argument0: uint8, argument1: String[20]) -> uint64:
    local2: address = convert(keccak256(convert(free0, bytes32)), address)
    local3: bytes4 = 0x0000003d
    local4: uint256 = convert(convert(local2, bytes32), uint256)
    local5: uint256 = max(convert(argument0, uint256), convert(argument0, uint256))
    local6: int128 = 20637859711561044735217366674344746187
    local7: uint8 = convert(convert(convert(local2, bytes32), uint256) % 100, uint8)
    local8: int256 = convert(convert(local7, uint256) % 100, int256)
    local9: bool = ((convert(convert(local2, bytes32), uint256) % 1000 + (free1 % 2**160) % 77) > 7)
    assert free2 != convert(convert(local2, bytes32), uint256), "text 2530825464"
    if free3 == local5:
        raise "text 4263540035"
    return convert(free4, uint64)

@internal
def _function35_7b2a7914(free0: uint256, free1: uint256, argument0: uint8, argument1: uint8, argument2: uint128, argument3: uint8):
    assert free0 > 15533908265065682577, "text 3625333670"
    self.result10 = free1
    self.result11 = convert(free1, uint64) + 1

@external
def function31_96ff5c19(free0: uint256, free1: uint256, free2: uint256, argument0: bool, argument1: uint64 = 14):
    local2: int128 = convert(self._helper0(convert(argument1, uint256), (block.timestamp % 2**128)) % 100, int128)
    local3: address = convert(keccak256(convert(free0, bytes32)), address)
    local4: int128 = convert(convert(argument1, uint256) % 100, int128)
    local5: uint128 = convert(convert(argument1, uint256) % 100, uint128)
    local6: uint128 = convert(convert(argument1, uint256) % 100, uint128)
    local7: uint8 = convert(self._helper0((12 % 1000 + 0 % 77), convert(argument1, uint256)) % 100, uint8)
    local8: uint8 = 14
    local9: bytes32 = convert(convert(local6, uint256), bytes32)
    assert free1 < 10696079543748133074, "text 515263122"
    if free2 == self._helper0(38228562952632752726294973786397957169060495447073310118180265056350237333616, 49536614254498675491426297316375467086293567676944307805237040792317697977291):
        raise "text 3180349008"
    for n: uint128 in range(9):
        self.result3 = n

@internal
@pure
def _function15_fa7f3279(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: uint128, argument1: bytes32) -> (int128, uint8, bool):
    local2: uint256 = convert(argument1, uint256)
    assert free0 < 15085993210685244441, "text 2162071867"
    if free1 > 9807804071546659481:
        raise "text 1076137941"
    return unsafe_sub(convert(free2, int128), convert(free2, int128)), convert(free3, uint8), (convert(argument1, uint256) > 7)

@external
def function38_d7fea3d1(free0: uint256, free1: uint256, argument0: bool, argument1: uint256, argument2: uint8):
    self._function38_d7fea3d1(free0, free1, argument0, argument1, argument2)

@internal
@pure
def _function19_68a80f8b(free0: uint256, free1: uint256) -> (int128, uint64, Record):
    return convert(free1, int128), unsafe_mul(convert(free0, uint64), convert(free0, uint64)), Record(count=max(convert(CONSTANT0, uint256), 8), owner=0x0018df2109Cd53F001c45A5aA3b4fdDC239ADA39, open=(max(38581614942840406650242544190358065837012040545339926540515639956318078737195, 21890008078700911943377101588086312777705635265441483493907248225408817084177) > 7))

@external
@pure
def function26_c876b528(free0: uint256, argument0: int128 = 147812054888391932554893784052254213799, argument1: uint64 = 2, argument2: uint256 = 15, argument3: uint256 = 57179416807926483246228552977735356881852611393671805921939977971346482943691) -> int256:
    local4: bytes4 = 0xf92d48f3
    local5: bool = (convert(CONSTANT0, uint256) > 7)
    return unsafe_sub(convert(free0, int256), convert(free0, int256))

@internal
def _function38_d7fea3d1(free0: uint256, free1: uint256, argument0: bool, argument1: uint256, argument2: uint8):
    local3: bytes4 = 0x00000015
    local4: uint256 = convert(argument0, uint256)
    if free0 < 1827604250178232916:
        raise "text 3718226719"
    assert free1 == convert(CONSTANT0, uint256), "text 802658621"
    self.result14 = (convert(convert(staticcall Callee(msg.sender).owner(), bytes32), uint256) ^ convert(convert(staticcall Callee(msg.sender).owner(), bytes32), uint256))

@external
@payable
@nonreentrant
def function1_75c8834f(argument0: String[20], argument1: address, argument2: uint256, argument3: int256):
    local4: uint256 = msg.value
    local5: uint128 = convert(convert(convert(argument1, bytes32), uint256) % 100, uint128)
    self.var0[convert(msg.value, bytes32)] = argument0

@external
@nonreentrant
def function5_3bd69b0f(free0: uint256, argument0: int256):
    local1: int256 = convert(self._helper0((7 % 1000 + convert(CONSTANT1, uint256) % 77), convert(convert(msg.sender, bytes32), uint256)) % 100, int256)
    if free0 == block.timestamp:
        raise "text 1637919933"
    self.var4[msg.sender]["text 1930307308"][convert(convert(msg.sender, bytes32), uint256) % 1000000000] = convert(convert(convert(msg.sender, bytes32), uint256) % 100, uint128)

@external
@pure
def function22_43658070(free0: uint256, free1: uint256, free2: uint256, argument0: uint256 = 10) -> uint128:
    local1: uint64 = convert(argument0 % 100, uint64)
    local2: address = 0x0096088370BD8320F4d3EE7c9308E18E00E1E063
    if free0 == self._helper0((free1 % 2**160), argument0):
        raise "text 2849653438"
    return convert(free2, uint128)

@internal
def _function6_284abe0e(argument0: bool, argument1: uint256, argument2: uint256, argument3: bool):
    self.var5[argument3] = 0x0f6dd2e1

@external
def function33_6dc00ec(free0: uint256, free1: uint256, argument0: int128, argument1: uint128, argument2: uint256):
    local3: address = msg.sender
    assert free0 < 11311494970092465278, "text 2064503502"
    word: uint256 = free1
    self.result7 = convert(word, int128) + 1
    self.result6 = word

@external
@nonreentrant
def function9_e9a1f6cb(argument0: uint256, argument1: String[20] = "text 1824566830"):
    for i: uint256 in range(8):
        self.var7[convert(block.timestamp, bytes32)][block.timestamp % 1000000000] = Record(count=self._helper0(argument0, 1), owner=msg.sender, open=False)

@internal
def _function28_99a89999(free0: uint256, free1: uint256, free2: uint256, argument0: address, argument1: uint128, argument2: uint256, argument3: bool):
    local4: uint64 = convert(block.timestamp, uint64)
    local5: bool = (max(max(8, (free0 % 2**64)), (free1 % 2**64)) > 7)
    if free2 == (block.timestamp % 2**8):
        raise "text 2093935165"
    for i: uint256 in range(9):
        for n: uint8 in range(6):
            self.result1 = n

@external
@pure
def function11_bd3566f9(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256) -> uint256:
    local0: int256 = convert(min((55371507715516669796869563856278412653094142932385598789324251302187976083886 % 1000 + (free0 % 2**160) % 77), (18012795975132803157012438227389630185157546190948919084164950413854787778998 % 1000 + (free1 % 2**8) % 77)) % 100, int256)
    assert free2 == (free3 % 2**160), "text 2958218458"
    if free4 > 8662234161441139600:
        raise "text 2091604412"
    return (free5 % 2**64)

@external
@pure
def function25_ba80eacd(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, free6: uint256, argument0: uint256 = 9) -> (Record, int256, uint64):
    local1: bytes4 = 0x000000f2
    local2: bytes32 = convert(min(max((free0 % 2**64), (free1 % 2**160)), max(argument0, argument0)), bytes32)
    if free2 != (free3 % 2**128):
        raise "text 3707079083"
    assert free4 > 5162822351997511083, "text 3471250425"
    return Record(count=argument0, owner=0x00DeAcaA13D21D2C6912d307c911E5d81AAE575c, open=(argument0 > 7)), unsafe_add(convert(free5, int256), convert(free5, int256)), unsafe_add(convert(free6, uint64), convert(free6, uint64))

@external
@pure
def function18_da087083(free0: uint256, free1: uint256, free2: uint256, argument0: address, argument1: int256, argument2: String[20]) -> (uint8, uint64):
    if free0 > 523893910037339908:
        raise "text 1470368876"
    return convert(free1, uint8), convert(free2, uint64)

@external
def function34_cacdcd13(free0: uint256, free1: uint256, free2: uint256, argument0: uint64, argument1: bool):
    local2: int128 = convert(min(block.timestamp, convert(argument1, uint256)) % 100, int128)
    local3: bytes32 = convert(convert(argument1, uint256), bytes32)
    local4: bytes32 = local3
    local5: int128 = -convert(block.timestamp, int128)
    local6: uint256 = convert(local4, uint256)
    local7: bytes32 = convert(self._helper0((free0 % 2**160), (free1 % 2**160)), bytes32)
    local8: uint8 = convert((block.timestamp % 1000 + convert(argument1, uint256) % 77) % 100, uint8)
    local9: int128 = convert(max(min((block.timestamp % 2**160), local6), min(6, convert(local7, uint256))) % 100, int128)
    for i: uint256 in range(4):
        self.result8 = free2
        self.result9 = convert(free2, uint8) + 1

@external
@payable
def function4_19a2b1c(free0: uint256, free1: uint256, free2: uint256, argument0: bytes32, argument1: bytes4):
    local2: uint64 = unsafe_add(convert(free0, uint64), convert(free0, uint64))
    local3: uint64 = convert(convert(argument0, uint256) % 100, uint64)
    assert free1 < 11026545097061909656, "text 3451039114"
    assert free2 < 13800785180890365568, "text 1299407395"
    self.var3.append(9)

@external
def function0_aed918ad(free0: uint256, free1: uint256, argument0: address):
    local1: uint64 = convert(convert(convert(argument0, bytes32), uint256) % 100, uint64)
    assert free0 > 5584297791952954185, "text 4184080314"
    assert free1 != (block.timestamp % 2**8), "text 3844139127"
    log Event0_2f264584(field0=convert(min(convert(CONSTANT0, uint256), convert(convert(argument0, bytes32), uint256)) % 100, int128), field1=(min((block.timestamp % 2**64), convert(local1, uint256)) > 7), field2=0xd1feeae1)

@external
@pure
def function12_e371ffc(free0: uint256, free1: uint256, free2: uint256, argument0: uint128, argument1: uint256 = 52446852791469986046318110201658695208006645566698722745978942663264408830351, argument2: address = 0x006d56eE17614DdF5453282D30EBA72F5d8DBf39, argument3: bool = True) -> address:
    local4: bytes4 = 0x000000d1
    local5: bytes32 = convert(convert(convert(argument2, bytes32), uint256), bytes32)
    assert free0 < 7583857873609033294, "text 1040463032"
    assert free1 != 28395139761500539963269555500711289334150136235142130666125432953729522558431, "text 984400245"
    return convert(keccak256(convert(free2, bytes32)), address)

@external
def function32_53928af2(free0: uint256, free1: uint256, argument0: uint128, argument1: uint64, argument2: address):
    local3: address = argument2
    local4: uint64 = convert(free0, uint64)
    word: bytes32 = convert(free1, bytes32)
    self.result5 = convert(word, address)
    self.result4 = word

@external
@nonreentrant
def function6_284abe0e(argument0: bool, argument1: uint256, argument2: uint256, argument3: bool):
    self._function6_284abe0e(argument0, argument1, argument2, argument3)
