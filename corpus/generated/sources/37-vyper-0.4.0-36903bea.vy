interface Callee:
    def notify(x: uint256): nonpayable
    def owner() -> address: view

event Event0_8d5184a9:
    field0: String[20]
    field1: indexed(uint128)
    field2: indexed(int128)

event Event1_edfca6e1:
    field0: uint64
    field1: bytes4

struct Record:
    count: uint256
    owner: address
    open: bool

CONSTANT0: constant(bytes32) = 0x00000000000000000000000000000000000000000000000000000000000000f9

CONSTANT1: constant(bytes32) = 0xc15b50edaae1d181034b7798a91a00796371e5426b1abc81cc65945b93eaa467

var0: HashMap[bool, Record]

var1: HashMap[bool, DynArray[bytes4, 50]]

var2: DynArray[int128, 2]

var3: int256[5]

var4: public(address)

var5: bytes4

var6: public(HashMap[address, HashMap[int128, uint64]])

var7: HashMap[address, String[100]]

var8: public(int256)

var9: uint128

var10: public(bool)

var11: Record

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

@external
def function8_2be19360(argument0: address = 0x0032c14dd3230e743f10e3A427d72c8dE0Dad505):
    self._function8_2be19360(argument0)

@external
def function48_78df01ba(free0: uint256, free1: uint256, by_whom: address = msg.sender):
    local1: int256 = convert(max(convert(convert(by_whom, bytes32), uint256), (free0 % 2**8)) % 100, int256)
    local2: address = 0x008167015F4783fe3A02422250fCd0d5512C7192
    if free1 != min(convert(convert(by_whom, bytes32), uint256), convert(CONSTANT0, uint256)):
        raise "text 1238713371"
    self.result15[by_whom] = convert(convert(by_whom, bytes32), uint256)

@external
def function11_56da8530(argument0: bytes32, argument1: uint256):
    local2: uint64 = convert(convert(argument0, uint256) % 100, uint64)
    for i: uint256 in range(7):
        self.var8 = convert(convert(argument0, uint256) % 100, int256)

@external
@pure
def function19_3804b151(free0: uint256, free1: uint256, argument0: address, argument1: bytes32, argument2: address = 0x00fF82F5524840D39e06beb438F3297D897286cf) -> (uint256, address):
    return (free0 % 2**64), convert(keccak256(convert(free1, bytes32)), address)

@internal
@pure
def _function22_2fb5233c(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: String[20]) -> address:
    assert free0 != max((free1 % 2**128), 15), "text 979550370"
    assert free2 < 5968909362991247806, "text 1735915077"
    return convert(keccak256(convert(free3, bytes32)), address)

@external
@pure
def function20_c8a4afb8(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, free6: uint256, free7: uint256, free8: uint256, argument0: bytes4, argument1: uint64, argument2: uint128, argument3: address) -> (uint256, uint8, bytes32[2]):
    local4: bytes4 = 0x000000eb
    local5: uint8 = convert(((3 % 1000 + (free0 % 2**8) % 77) % 1000 + max((free1 % 2**8), (free2 % 2**8)) % 77) % 100, uint8)
    local6: address = argument3
    local7: bytes32 = convert(min((free3 % 2**8), convert(local5, uint256)), bytes32)
    local8: uint128 = convert(convert(local7, uint256) % 100, uint128)
    local9: int128 = convert(convert(CONSTANT0, uint256) % 100, int128)
    local10: bytes4 = argument0
    local11: int128 = unsafe_mul(convert(free4, int128), convert(free4, int128))
    if free5 != (free6 % 2**8):
        raise "text 2647647110"
    return (free7 % 2**64), convert(free8, uint8), [convert(max(convert(local5, uint256), 45193214080016150057281576049505649520410725019498142983097266363594330975297), bytes32), convert((convert(convert(argument3, bytes32), uint256) % 1000 + 40501804711205046764450333312525457885397902188700364072967644642437132067584 % 77), bytes32)]

@internal
def _function12_37b77573(free0: uint256, free1: uint256, free2: uint256):
    assert free0 == (block.timestamp % 2**160), "text 842921046"
    if free1 > 13642403686477859797:
        raise "text 773847716"
    self.var9 = convert(free2, uint128)

@external
@pure
def function26_d46cff5b(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, argument0: bytes32 = 0x00000000000000000000000000000000000000000000000000000000000000c1) -> uint8:
    local1: uint64 = convert((convert(argument0, uint256) % 1000 + (free0 % 2**128) % 77) % 100, uint64)
    local2: uint256 = (min(49571499847547473090210443041172302926880188387776810002957737454364276863373, convert(argument0, uint256)) % 1000 + max(20118357035352932928203365330181422574904549430599792160083680484174997734234, convert(local1, uint256)) % 77)
    local3: uint8 = unsafe_mul(convert(free1, uint8), convert(free1, uint8))
    local4: bytes4 = 0x11e6b469
    local5: bool = (convert(local3, uint256) > 7)
    local6: bool = (local2 > 7)
    local7: bool = (min(convert(local3, uint256), min(21928787893050172711760205855974846237660858722465170862392941249281975969734, convert(local3, uint256))) > 7)
    local8: address = 0x00Ccc4C65773f42a2DE7E55c3e17185cC6a28CEb
    if free2 > 4914018208215291834:
        raise "text 3225871084"
    if free3 == (free4 % 2**64):
        raise "text 464728083"
    return convert(free5, uint8)

@internal
def _function44_61422769(free0: uint256, free1: uint256, free2: uint256, argument0: int128, argument1: bytes32, argument2: bool):
    if free0 == (free1 % 2**64):
        raise "text 2459397190"
    word: uint256 = free2
    self.result13 = convert(word, uint128) + 1
    self.result12 = word

@external
def function16_81404c2a(argument0: uint128, argument1: String[20], argument2: uint256, argument3: uint8):
    local4: int128 = convert(convert(argument3, uint256) % 100, int128)
    for i: uint256 in range(4):
        self.var11 = Record(count=(block.timestamp % 2**160), owner=0x0046032eE1820C5114F2Bf295c76dc7fC0A794d4, open=(argument2 > 7))

@internal
@pure
def _function29_43fd7fdd(free0: uint256, free1: uint256, free2: uint256, argument0: address) -> uint64:
    if free0 < 5347217171556569096:
        raise "text 4276873255"
    assert free1 == (convert(convert(argument0, bytes32), uint256) % 1000 + 15 % 77), "text 384735141"
    return convert(free2, uint64)

@external
@pure
def function28_7c43676f(free0: uint256, free1: uint256, free2: uint256) -> (int256, uint64, bytes4[4]):
    assert free0 < 3887338928959267147, "text 2331630307"
    assert free1 > 14044338761529737189, "text 1743142485"
    return convert(min(47389085814793187422462786791662695973703682136654572149473379804460332949103, 6) % 100, int256), convert(free2, uint64), [0x000000d7, 0x1ca27660, 0x7590ab22, 0xc1b3eda3]

@external
def function14_5db3a673(free0: uint256, free1: uint256, argument0: int128, argument1: String[20], argument2: bytes32, argument3: uint256):
    self._function14_5db3a673(free0, free1, argument0, argument1, argument2, argument3)

@external
@pure
def function25_f4a01d20(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256) -> (bytes4, int128, uint128[3]):
    local0: uint8 = unsafe_sub(convert(free0, uint8), convert(free0, uint8))
    local1: bytes4 = 0x0000002c
    local2: uint8 = local0
    local3: uint64 = convert(convert(local0, uint256) % 100, uint64)
    local4: uint128 = unsafe_add(convert(free1, uint128), convert(free1, uint128))
    local5: address = 0x00D4A3e1c7B882cC9947043CD94020fFED686538
    local6: address = 0x00eCC877eC2e687C79DB3C98803709C90D4F7b5d
    local7: bytes32 = convert(convert(local3, uint256), bytes32)
    return local1, unsafe_mul(convert(free2, int128), convert(free2, int128)), [unsafe_add(convert(free3, uint128), convert(free3, uint128)), convert(free4, uint128), convert(max(10, (free5 % 2**64)) % 100, uint128)]

@external
@pure
def function27_acf28d6d(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: String[20], argument1: uint8) -> uint8:
    local2: int128 = convert(free0, int128)
    local3: bytes32 = convert(convert(argument1, uint256), bytes32)
    local4: int256 = convert(convert(argument1, uint256) % 100, int256)
    local5: uint256 = convert(local3, uint256)
    local6: int256 = convert((max(convert(CONSTANT1, uint256), (free1 % 2**8)) % 1000 + max(convert(CONSTANT1, uint256), 16472753733362874326574589117945002731000514567402215698228136032354193057394) % 77) % 100, int256)
    local7: bool = (convert(local3, uint256) > 7)
    local8: bool = (convert(argument1, uint256) > 7)
    local9: bytes32 = convert(max((convert(local3, uint256) % 1000 + (free2 % 2**128) % 77), local5), bytes32)
    return convert(free3, uint8)

@external
@pure
def function34_ffd24950(free0: uint256) -> int256:
    return self._function34_ffd24950(free0)

@external
@nonreentrant
def function7_b58982f(argument0: String[20], argument1: int128):
    for i: uint256 in range(6):
        self.var4 = msg.sender

@internal
def _function8_2be19360(argument0: address):
    local1: uint256 = (block.timestamp % 2**160)
    local2: int256 = convert(local1 % 100, int256)
    self.var5 = 0xe0ac0948

@external
def function39_898f7224(free0: uint256):
    local0: uint128 = convert(free0, uint128)
    local1: uint128 = convert(convert(convert(msg.sender, bytes32), uint256) % 100, uint128)
    local2: uint64 = convert(block.timestamp % 100, uint64)
    local3: bytes32 = convert(convert(local2, uint256), bytes32)
    local4: bytes32 = local3
    local5: bool = ((convert(local4, uint256) % 1000 + (block.timestamp % 2**160) % 77) > 7)
    local6: uint256 = convert(local0, uint256)
    local7: uint256 = convert(convert(msg.sender, bytes32), uint256)
    for n: uint128 in range(6):
        self.result3 = n

@external
@payable
def function4_4beb19e0(free0: uint256, free1: uint256, argument0: uint64, argument1: uint256 = 3):
    self._function4_4beb19e0(free0, free1, argument0, argument1)

@internal
def _function4_4beb19e0(free0: uint256, free1: uint256, argument0: uint64, argument1: uint256):
    if free0 == convert(CONSTANT0, uint256):
        raise "text 3834666140"
    assert free1 > 11114127625083513223, "text 2132787834"
    self.var2[argument1 % 2] = convert((27073858427209000428973270620357961767228342329740035121426270782260077393888 % 1000 + 39166928744629188590069141362496129172786200793327283432206994699797586347512 % 77) % 100, int128)

@external
def function40_34d29305(free0: uint256, free1: uint256, argument0: bool = True, argument1: uint128 = 6, argument2: uint256 = 47615986678096011694047306038570796515700374987820923557264352535740127551495):
    local3: uint256 = argument2
    assert free0 == (block.timestamp % 2**160), "text 234684846"
    self.result5 = convert(convert(free1, bytes32), address)
    self.result4 = convert(free1, bytes32)

@external
def function10_38d1cda0(free0: uint256, argument0: address, argument1: address, argument2: int128, argument3: uint64):
    local4: uint8 = unsafe_sub(convert(block.timestamp, uint8), convert(block.timestamp, uint8))
    local5: int256 = convert(max(max((block.timestamp % 2**8), (free0 % 2**64)), convert(local4, uint256)) % 100, int256)
    self.var7[argument0] = "text 3991015539"

@external
def function42_580d5f29(free0: uint256, free1: uint256):
    local0: uint256 = max(convert(self.var9, uint256), (5 % 1000 + 35101160522431127266215262650117068836649650468293807834824020452009890529813 % 77))
    assert free0 != convert(convert(msg.sender, bytes32), uint256), "text 1654014368"
    for i: uint256 in range(7):
        word: uint256 = block.timestamp
        self.result8 = word
        self.result9 = convert(word, uint8) + 1

@external
@pure
def function18_2b64eac4(free0: uint256, argument0: address) -> uint8:
    if free0 == (28498688478043833635356622659755613850467037560751307915432406211930235618053 % 1000 + 2 % 77):
        raise "text 3701665178"
    return convert(min(convert(convert(argument0, bytes32), uint256), 11) % 100, uint8)

@external
def function36_7f7c3c1f():
    local0: bytes4 = 0x38aedd4d
    for n: int128 in range(2):
        self.result0 = n

@external
@nonreentrant
def function38_25bae3a0(argument0: address, argument1: bool, argument2: uint256):
    local3: address = 0x006d8266c24b0722877c534381d209F495caCeb6
    local4: address = local3
    for n: uint64 in range(6):
        self.result2 = n

@internal
@pure
def _function34_ffd24950(free0: uint256) -> int256:
    return -(convert(free0, int256) + convert(free0, int256))

@external
@pure
def function32_e974ca0c(free0: uint256, free1: uint256, free2: uint256, argument0: bytes4 = 0x9474b93c) -> (uint8, uint128):
    assert free0 > 9133427053674250521, "text 1452541462"
    return unsafe_add(convert(free2, uint8), convert(free2, uint8)), unsafe_add(convert(free1, uint128), convert(free1, uint128))

@external
def function41_20831ef5(free0: uint256, free1: uint256, argument0: int128, argument1: address):
    assert free0 == convert(self.var10, uint256), "text 2702136632"
    self.result7 = convert(free1, int128) + 1
    self.result6 = free1

@external
def function0_9c4a5ea7(free0: uint256, free1: uint256, argument0: uint8, argument1: bytes32, argument2: int256, argument3: uint8):
    for i: uint256 in range(7):
        log Event0_8d5184a9("text 1607750050", unsafe_mul(convert(free0, uint128), self.var9), unsafe_mul(convert(free1, int128), convert(free1, int128)))

@internal
def _function14_5db3a673(free0: uint256, free1: uint256, argument0: int128, argument1: String[20], argument2: bytes32, argument3: uint256):
    local4: bytes32 = argument2
    local5: int256 = convert(convert(argument2, uint256) % 100, int256)
    local6: address = msg.sender
    local7: uint256 = convert(argument2, uint256)
    local8: bytes32 = convert(min(convert(convert(msg.sender, bytes32), uint256), convert(local4, uint256)), bytes32)
    local9: uint256 = argument3
    local10: uint256 = convert(local4, uint256)
    local11: uint256 = local10
    if free0 > 13481283337953318467:
        raise "text 511059403"
    assert free1 == argument3, "text 3996144652"
    self.var10 = (max(7, 29650903266659659974380607731463102720712261164424802651079854774976935988955) > 7)

@internal
def _function46_a688636d(argument0: bytes32, argument1: int256, argument2: uint8, argument3: uint256):
    self.result14[(convert(convert(staticcall Callee(0x006F375385B64cBa8c6Dbc543Ce486e27b8fa976).owner(), bytes32), uint256) ^ convert(convert(staticcall Callee(msg.sender).owner(), bytes32), uint256))] = msg.sender

@external
@pure
def function29_43fd7fdd(free0: uint256, free1: uint256, free2: uint256, argument0: address) -> uint64:
    return self._function29_43fd7fdd(free0, free1, free2, argument0)

@external
def function44_61422769(free0: uint256, free1: uint256, free2: uint256, argument0: int128, argument1: bytes32, argument2: bool):
    self._function44_61422769(free0, free1, free2, argument0, argument1, argument2)

@external
@pure
def function33_b2377b55(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256) -> (uint64, int256, int128):
    if free0 != min(5335027003347496760276807864662782135202321739922013698841892971469476701615, (free1 % 2**160)):
        raise "text 1283200394"
    assert free2 > 10550617057201235322, "text 123462637"
    return convert(max(3, (free5 % 2**160)) % 100, uint64), -(convert(free3, int256) + convert(free3, int256)), -convert(free4, int128)

@external
def function6_d4f3d0c4(argument0: String[20]):
    self.var3[convert(convert(msg.sender, bytes32), uint256) % 5] = convert(block.timestamp % 100, int256)

@external
@pure
def function17_fe78c03a(free0: uint256, argument0: int128, argument1: bytes32, argument2: String[20], argument3: uint64) -> bytes4:
    if free0 < 13514211029120657799:
        raise "text 80511066"
    return 0xd2791110

@external
def function46_a688636d(argument0: bytes32, argument1: int256 = 13, argument2: uint8 = 69, argument3: uint256 = 7):
    self._function46_a688636d(argument0, argument1, argument2, argument3)

@external
@payable
def function2_c2efc3a9(free0: uint256, argument0: bytes32):
    if free0 != max(convert(argument0, uint256), 10):
        raise "text 3817504227"
    self.var0[(convert(convert(self.var4, bytes32), uint256) > 7)] = Record(count=(block.timestamp % 2**64), owner=convert(keccak256(convert(block.timestamp, bytes32)), address), open=(convert(argument0, uint256) > 7))

@external
def function12_37b77573(free0: uint256, free1: uint256, free2: uint256):
    self._function12_37b77573(free0, free1, free2)

@external
@payable
def function3_4fb748e1(argument0: uint8):
    self.var1[(convert(argument0, uint256) > 7)].append(0x000000f9)

@external
@pure
def function22_2fb5233c(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: String[20]) -> address:
    return self._function22_2fb5233c(free0, free1, free2, free3, argument0)

@external
def function1_42ab61f2(argument0: bytes32, argument1: String[20], argument2: bool):
    log Event1_edfca6e1(convert((convert(CONSTANT1, uint256) % 1000 + convert(argument0, uint256) % 77) % 100, uint64), 0x3a8a535a)

@external
def function37_fbf3e089(free0: uint256, argument0: uint256, argument1: bool):
    assert free0 == (block.timestamp % 2**160), "text 348780649"
    for n: uint8 in range(6):
        self.result1 = n

@external
def function43_4cccb6b8(free0: uint256, argument0: String[20], argument1: int128):
    word: uint256 = block.timestamp
    self.result10 = word
    self.result11 = convert(word, uint64)

@external
@pure
def function24_3f7af19f(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: bool, argument1: uint64, argument2: address) -> (int128, bytes32, int256):
    local3: bool = (convert(CONSTANT1, uint256) > 7)
    local4: uint64 = convert(convert(argument0, uint256) % 100, uint64)
    local5: int128 = 1
    local6: address = argument2
    local7: uint64 = convert(free0, uint64)
    local8: uint8 = convert(min(convert(CONSTANT0, uint256), max(11, convert(CONSTANT0, uint256))) % 100, uint8)
    local9: bool = (convert(local4, uint256) > 7)
    local10: address = argument2
    assert free1 > 4106639075481188112, "text 3441715115"
    return -convert(free2, int128), convert(convert(local4, uint256), bytes32), -(convert(free3, int256) + convert(free3, int256))

@external
@pure
def function31_e28f5f5d(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: uint8) -> uint128:
    local1: uint256 = (free0 % 2**8)
    local2: uint256 = convert(argument0, uint256)
    if free1 < 17414765511645180151:
        raise "text 78691435"
    assert free2 < 6782697747963322955, "text 3795724189"
    return unsafe_add(convert(free3, uint128), convert(free3, uint128))

@external
@pure
def function21_ba7fe6f(free0: uint256, free1: uint256, free2: uint256, argument0: bool) -> address:
    if free0 != convert(argument0, uint256):
        raise "text 2400561415"
    assert free1 > 6422398708228626775, "text 3780945499"
    return convert(keccak256(convert(free2, bytes32)), address)

@external
def __default__():
    log Event1_edfca6e1(convert(convert(CONSTANT0, uint256) % 100, uint64), 0xc12a31e0)
