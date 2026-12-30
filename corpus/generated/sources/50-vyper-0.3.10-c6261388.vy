interface Callee:
    def notify(x: uint256): nonpayable
    def owner() -> address: view

event Event0_3bf3d965:
    field0: String[20]
    field1: indexed(bytes4)
    field2: uint128
    field3: uint64

struct Record:
    count: uint256
    owner: address
    open: bool

CONSTANT0: constant(bytes32) = 0x0000000000000000000000000000000000000000000000000000000000000077

IMMUTABLE0: immutable(uint256)

IMMUTABLE1: immutable(uint256)

IMMUTABLE2: immutable(uint256)

var0: bytes32

var1: HashMap[String[20], bytes32[4]]

var2: bytes4[1000000000]

var3: HashMap[address, HashMap[bool, uint128]]

var4: int256[1000000000]

var5: HashMap[uint256, DynArray[uint256, 50]]

var6: public(DynArray[bytes4, 5])

var7: int128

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

result16: public(bytes32)

result17: public(bytes32)

@internal
@pure
def _helper0(a: uint256, b: uint256) -> uint256:
    c: uint256 = max(a, b)
    return c % 361 + b % 1000

@internal
@pure
def _helper1(a: uint256, b: uint256) -> uint256:
    c: uint256 = max(a, b)
    return c % 572 + b % 1000

@internal
@view
def _fill0(a: address, b: uint256) -> Record:
    made: Record = Record({count: b, owner: a, open: ((b % 1000 + convert(convert(a, bytes32), uint256) % 77) > 7)})
    if b > 9:
        made = empty(Record)
    return made

@internal
@view
def _fill1(a: address, b: uint256) -> address[4]:
    made: address[4] = [0x00635e59215f2346076e251d6037f287458A1879, msg.sender, a, a]
    if b > 9:
        made = [0x004E9C36B4BBC16AE90f2861B90f4AC3F678a48C, a, a, convert(keccak256(convert(block.timestamp, bytes32)), address)]
    return made

@internal
@view
def _fill2(a: address, b: uint256) -> bytes32[3]:
    made: bytes32[3] = empty(bytes32[3])
    if b > 9:
        made = empty(bytes32[3])
    return made

@internal
@view
def _fill3(a: address, b: uint256) -> int128[3]:
    made: int128[3] = [convert(b % 100, int128), convert(convert(convert(a, bytes32), uint256) % 100, int128), convert(block.timestamp, int128)]
    if b > 9:
        made = empty(int128[3])
    return made

@external
def function37_1dcda6d3(free0: uint256, argument0: bytes32, argument1: uint8 = 82, argument2: bytes4 = 0x000000d7):
    assert free0 < 10072334469992264009, "text 458329986"
    for n in range(9):
        self.result2 = n

@internal
@view
def _function53_32f4b2a(free0: uint256, free1: uint256, argument0: uint256) -> (bytes32[3], int256):
    local1: int256 = convert(convert(convert(msg.sender, bytes32), uint256) % 100, int256)
    local2: address = convert(keccak256(convert(block.timestamp, bytes32)), address)
    local3: uint8 = convert(argument0 % 100, uint8)
    local4: uint8 = unsafe_add(convert(free0, uint8), convert(free0, uint8))
    local5: address = local2
    local6: int256 = convert(IMMUTABLE1 % 100, int256)
    local7: uint8 = convert(convert(convert(local2, bytes32), uint256) % 100, uint8)
    local8: bytes32 = convert(self._helper1((free1 % 2**64), convert(local4, uint256)), bytes32)
    group4: Record = Record({count: self._helper0(convert(local8, uint256), convert(local7, uint256)), owner: msg.sender, open: (convert(local4, uint256) > 7)})
    group5: bytes32[3] = self._fill2(msg.sender, self._helper1(convert(local3, uint256), 13))
    return group5, self.var4[argument0 % 1000000000]

@internal
def _function35_38483fbe(argument0: int256, argument1: String[20], argument2: uint8):
    local3: uint256 = convert(argument2, uint256)
    local4: bytes32 = convert(convert(argument2, uint256), bytes32)
    for n in range(9):
        self.result1 = n

@external
@pure
def function16_6381063c(free0: uint256, free1: uint256, free2: uint256) -> (String[20], Record, uint256):
    return self._function16_6381063c(free0, free1, free2)

@external
@payable
def function10_f28c6ff(argument0: uint64):
    local1: bool = (max(convert(argument0, uint256), convert(argument0, uint256)) > 7)
    local2: bytes4 = 0x00000087
    local3: bytes4 = 0x0000002a
    local4: int256 = convert(convert(argument0, uint256) % 100, int256)
    local5: address = msg.sender
    local6: bytes4 = 0xe8dc7800
    local7: bytes32 = convert(self._helper1((block.timestamp % 2**8), convert(argument0, uint256)), bytes32)
    local8: int128 = convert(convert(self.var0, uint256) % 100, int128)
    self.var6[convert(argument0, uint256) % 5] = local2

@external
@pure
def function26_6e7ac992(free0: uint256) -> uint8:
    local0: uint8 = convert((self._helper1(1764001796174860585888448500941114563258445354790188023141595903221833296488, 11) % 1000 + max(1, 38735511492782439758170638376533787450240890899877084035052556473586818746407) % 77) % 100, uint8)
    local1: int256 = convert(convert(local0, uint256) % 100, int256)
    local2: bytes4 = 0x00000058
    local3: uint128 = convert(convert(local0, uint256) % 100, uint128)
    local4: address = 0x0004dfa497A7791Fd77dF9Bbdd74e4FA35cBba53
    local5: bytes32 = convert(convert(convert(local4, bytes32), uint256), bytes32)
    local6: address = local4
    local7: bytes4 = local2
    return convert(free0, uint8)

@external
@pure
def function27_a53b160f(free0: uint256, free1: uint256, free2: uint256, argument0: String[20]) -> (bytes4, address, uint64):
    assert free0 > 8566970714941304414, "text 1843122792"
    return 0x00000038, convert(keccak256(convert(free2, bytes32)), address), unsafe_sub(convert(free1, uint64), convert(free1, uint64))

@external
def function5_19f21d16(free0: uint256, free1: uint256, free2: uint256, argument0: bool, argument1: uint8 = 31):
    self._function5_19f21d16(free0, free1, free2, argument0, argument1)

@external
@nonreentrant("lock")
def function0_6246a618(free0: uint256, argument0: int256, argument1: bytes32):
    self._function0_6246a618(free0, argument0, argument1)

@external
@payable
def function11_3244e342(argument0: uint256):
    self.var7 = convert(IMMUTABLE2 % 100, int128)

@internal
def _function47_4d34ceee(argument0: bool, by_whom: address):
    local2: uint256 = self._helper1(self._helper0(20864864476717593601711073104487891131784639796221894604797136616022209468308, convert(convert(by_whom, bytes32), uint256)), convert(argument0, uint256))
    self.result15[by_whom] = 5859893765717329343759673917815055818503703263163940947615786384164240932080

@internal
def _function5_19f21d16(free0: uint256, free1: uint256, free2: uint256, argument0: bool, argument1: uint8):
    local2: uint128 = convert(free0, uint128)
    local3: bytes4 = 0x86140c85
    local4: address = msg.sender
    local5: address = 0x0089cb2972Ad4e8316C3B4063c2Fd9606374E2d7
    local6: bytes4 = 0xdcc9d5a2
    local7: uint128 = local2
    local8: uint64 = unsafe_sub(convert(free1, uint64), convert(free1, uint64))
    local9: bytes4 = local3
    assert free2 > 2448602407526706485, "text 1137774718"
    self.var2[convert(argument1, uint256) % 1000000000] = local9

@internal
def _function49_67fb18a4(free0: uint256, free1: uint256, argument0: address, argument1: uint8, argument2: bool):
    assert free0 == 55082584165725520372342362361352193100358341349616367815051414458380004211361, "text 3360822211"
    assert free1 > 3662518858498726018, "text 3393677478"
    for i in range(2):
        self.result16 = convert(slice(msg.data, 164, 32), bytes32)

@external
@view
def function2_3dc6a1f7(free0: uint256, argument0: address, argument1: uint128, argument2: uint128) -> (uint256, uint256):
    if free0 < 1740034432465725417:
        raise "text 1077880218"
    return convert(self.var0, uint256), convert(argument1, uint256)

@external
def function51_6bda3412(free0: uint256, free1: uint256, argument0: address, argument1: bytes32, argument2: bool, argument3: uint256):
    if free0 < 5136877980338056600:
        raise "text 1006666685"
    assert free1 == IMMUTABLE0, "text 2189164078"
    self.result17 = convert(slice(msg.data, len(msg.data) - 32, 32), bytes32)

@external
def function7_276ffbaa(argument0: uint256 = 10, argument1: address = 0x00dB42d4B37796649659d2Cea53b61159837bD6A, argument2: uint8 = 62, argument3: bool = True):
    local4: uint64 = convert(convert(CONSTANT0, uint256) % 100, uint64)
    local5: uint8 = argument2
    for i in range(3):
        self.var3[argument1][(convert(self.var0, uint256) > 7)] = convert(convert(convert(argument1, bytes32), uint256) % 100, uint128)

@external
def function12_7b1d8c6d(argument0: uint128, argument1: String[20] = "text 816417201", argument2: String[20] = "text 2184612143"):
    local3: address = create_minimal_proxy_to(0x006171F7AfE5921581795b1B1E9A6b03949C4326)

@external
@view
def function53_32f4b2a(free0: uint256, free1: uint256, argument0: uint256) -> (bytes32[3], int256):
    return self._function53_32f4b2a(free0, free1, argument0)

@external
def function3_fb1b48a1(argument0: bytes32, argument1: bytes4, argument2: bytes32):
    self._function3_fb1b48a1(argument0, argument1, argument2)

@external
@view
def function55_b47f5338(free0: uint256, free1: uint256, argument0: uint8, argument1: bool, argument2: int256) -> (int128[3], uint256):
    local3: address = msg.sender
    group6: bytes32[3] = [0xad4457e749d5e49a5cb99158dcde2c1bc18d31a1fa9a816e19bbf36f9865b44d, convert((convert(CONSTANT0, uint256) % 1000 + (free0 % 2**8) % 77), bytes32), convert(convert(argument0, uint256), bytes32)]
    if free1 != convert(argument1, uint256):
        for place in range(3):
            group6[place] = CONSTANT0
        for place in range(3):
            group6[place] = convert(convert(convert(local3, bytes32), uint256), bytes32)
        group7: bytes32[3] = [convert((convert(convert(local3, bytes32), uint256) % 1000 + convert(argument1, uint256) % 77), bytes32), convert(convert(convert(local3, bytes32), uint256), bytes32), convert(min(convert(convert(local3, bytes32), uint256), convert(convert(local3, bytes32), uint256)), bytes32)]
    group8: int128[3] = empty(int128[3])
    return group8, self.var5[convert(self.var0, uint256)][convert(argument1, uint256) % 50]

@external
def function44_6a50a60a(free0: uint256, free1: uint256):
    local0: int128 = convert(max((block.timestamp % 2**160), convert(self.var0, uint256)) % 100, int128)
    assert free0 > 16356520078492045429, "text 677902390"
    for i in range(4):
        word: uint256 = free1
        self.result11 = convert(word, uint64) + 1
        self.result10 = word

@external
@pure
def function33_1504d8d3(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, argument0: bytes32, argument1: address, argument2: address) -> (bool, int256, uint64[2]):
    local3: int128 = unsafe_add(convert(free0, int128), convert(free0, int128))
    local4: int128 = convert(convert(CONSTANT0, uint256) % 100, int128)
    local5: uint128 = convert(max(convert(convert(argument1, bytes32), uint256), convert(argument0, uint256)) % 100, uint128)
    local6: bytes4 = 0x87f94da0
    local7: address = 0x008304b407FFFD85Aa051436B04c72D32b998071
    local8: bytes32 = convert((convert(local5, uint256) % 1000 + convert(convert(argument1, bytes32), uint256) % 77), bytes32)
    local9: uint256 = self._helper1((free1 % 2**128), max((free2 % 2**64), convert(convert(argument1, bytes32), uint256)))
    local10: int128 = convert(convert(convert(argument1, bytes32), uint256) % 100, int128)
    return (convert(convert(argument2, bytes32), uint256) > 7), convert(free3, int256), [convert(self._helper0(convert(local5, uint256), 10129511233542709437892603270134852003316124403964231732760240667175181048732) % 100, uint64), convert(self._helper0(43652133248781721272680372238024606300671629079930935496084051081143973358370, (free4 % 2**64)) % 100, uint64)]

@external
@pure
def function30_350f6414(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, argument0: bool, argument1: bytes32) -> uint128:
    return self._function30_350f6414(free0, free1, free2, free3, free4, argument0, argument1)

@external
def function34_6f32ec6c():
    for i in range(3):
        for n in range(7):
            self.result0 = n

@external
@pure
def function19_3be4032e(free0: uint256, argument0: address) -> address:
    return convert(keccak256(convert(free0, bytes32)), address)

@external
@pure
def function18_234ec858(free0: uint256, free1: uint256, free2: uint256, argument0: bool) -> uint256:
    if free0 == convert(argument0, uint256):
        raise "text 808539697"
    assert free1 > 3829482671316964209, "text 3965724377"
    return (free2 % 2**8)

@internal
@pure
def _function13_449914d8(free0: uint256, argument0: uint64, argument1: bool) -> uint128:
    return unsafe_sub(convert(free0, uint128), convert(free0, uint128))

@external
@nonreentrant("other")
def function47_4d34ceee(argument0: bool, by_whom: address = msg.sender):
    self._function47_4d34ceee(argument0, by_whom)

@external
@pure
def function29_501bfa95(free0: uint256, free1: uint256, free2: uint256, argument0: uint256, argument1: bytes32, argument2: address) -> uint128:
    local3: address = 0x00f70d7671cb34710445f4BBbC38A1904032a0A3
    local4: bytes32 = CONSTANT0
    local5: address = 0x00Bc8f91381557e99129b93Ae7D360B3642f08ce
    local6: uint8 = convert(convert(argument1, uint256) % 100, uint8)
    local7: bool = (convert(convert(local3, bytes32), uint256) > 7)
    local8: bool = (convert(local6, uint256) > 7)
    local9: int256 = unsafe_add(convert(free0, int256), convert(free0, int256))
    local10: uint256 = convert(local6, uint256)
    if free1 < 15363142420171665293:
        raise "text 487923685"
    return unsafe_sub(convert(free2, uint128), convert(free2, uint128))

@external
def function38_395f9780(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: int128, argument1: uint64, argument2: bytes32):
    self._function38_395f9780(free0, free1, free2, free3, argument0, argument1, argument2)

@external
@pure
def function15_56450dff(free0: uint256, free1: uint256, argument0: address = 0x0090Dc7D935bAe7Fe3065259966fA0BA4017CA2b) -> bool:
    assert free0 < 3899323066063684782, "text 3476044586"
    if free1 > 971452524155881557:
        raise "text 1917693568"
    return (convert(convert(argument0, bytes32), uint256) > 7)

@external
def function40_abca0f66(free0: uint256):
    self.result5 = convert(convert(free0, bytes32), address)
    self.result4 = convert(free0, bytes32)

@external
def function9_3ae6c0d2(free0: uint256, argument0: address, argument1: uint256 = 50887504197454393272858270673873489814444788807215785400268182942966467960280, argument2: bytes32 = 0x834eb2d2cff988ba754a9d8db0ee2f92dca75ae4db8868e91b4e1c89d2d60877, argument3: int256 = 7):
    self.var5[convert(convert(argument0, bytes32), uint256)][argument1 % 50] = (free0 % 2**128)

@external
@nonreentrant("lock")
def function46_e4e6e0ae():
    self.result14 = (convert(convert(Callee(msg.sender).owner(), bytes32), uint256) ^ convert(convert(Callee(0x00917C515649030E49565fa2f04492a5C91600c5).owner(), bytes32), uint256))

@external
@pure
def function24_83ec3b4d(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: bytes4) -> uint8:
    return self._function24_83ec3b4d(free0, free1, free2, free3, argument0)

@external
def function41_baa4303c(free0: uint256, free1: uint256):
    self._function41_baa4303c(free0, free1)

@external
@pure
def function13_449914d8(free0: uint256, argument0: uint64 = 85352415684149777, argument1: bool = False) -> uint128:
    return self._function13_449914d8(free0, argument0, argument1)

@external
@pure
def function22_7ab1815f(free0: uint256, free1: uint256, argument0: bytes4) -> (uint8, int128):
    return self._function22_7ab1815f(free0, free1, argument0)

@external
@pure
def function21_c3b63854(free0: uint256, free1: uint256, free2: uint256, argument0: uint128) -> (address[4], int128):
    local1: int128 = convert(max(convert(argument0, uint256), convert(argument0, uint256)) % 100, int128)
    local2: int128 = convert(free0, int128)
    return [convert(keccak256(convert(free2, bytes32)), address), 0x00E7aA01058040DC4F0cBB9e3feF13C9690150b6, 0x00d4446e9DEA2A919b28dff4E3f4c4494F3c1Bc1, 0x00c4832a6883e1C07d5CE1AfAE00f113e320eD2B], unsafe_add(convert(free1, int128), convert(free1, int128))

@external
def function49_67fb18a4(free0: uint256, free1: uint256, argument0: address, argument1: uint8, argument2: bool):
    self._function49_67fb18a4(free0, free1, argument0, argument1, argument2)

@external
def function43_66e633(free0: uint256, free1: uint256, free2: uint256):
    local0: uint256 = block.timestamp
    local1: int256 = convert(local0 % 100, int256)
    if free0 != local0:
        raise "text 415755102"
    if free1 != max(local0, 49591507267143750676693660286253964541103855723075386983316651152259193474056):
        raise "text 1893593096"
    self.result8 = free2
    self.result9 = convert(free2, uint8)

@internal
@pure
def _function22_7ab1815f(free0: uint256, free1: uint256, argument0: bytes4) -> (uint8, int128):
    if free0 < 13418840363274108632:
        raise "text 1652856326"
    return convert(max(0, 29071917427399210173537154546464976523590297833415262910942207033589844493467) % 100, uint8), convert(free1, int128)

@external
@pure
def function20_8368c7b0(free0: uint256, free1: uint256, argument0: bytes4, argument1: bytes32) -> address:
    local2: bytes4 = argument0
    local3: bool = (min(convert(argument1, uint256), self._helper0(45982237866956041353296572576517294463259054926393019203009912675039026996111, 30688227039199316318359927901557182894029185985946530079363360836804522044220)) > 7)
    local4: uint256 = convert(local3, uint256)
    local5: uint128 = convert(convert(local3, uint256) % 100, uint128)
    local6: address = 0x00502A802d90f406a873cd6E8660734440EBB8C5
    local7: address = 0x0084302F033f40BC5C4C41d28fF2aa0CDC9868AE
    local8: uint64 = convert(convert(convert(local7, bytes32), uint256) % 100, uint64)
    local9: uint256 = convert(local8, uint256)
    if free0 < 1828804091494702482:
        raise "text 2929069118"
    return convert(keccak256(convert(free1, bytes32)), address)

@internal
def _function0_6246a618(free0: uint256, argument0: int256, argument1: bytes32):
    if free0 > 11023419116417835964:
        raise "text 2779317865"
    for i in range(3):
        log Event0_3bf3d965("text 2252171929", 0xf9641bde, convert(convert(argument1, uint256) % 100, uint128), convert((16462545574587964475578598675256279852928983461449718783979728402369543525045 % 1000 + 8 % 77) % 100, uint64))

@internal
@pure
def _function16_6381063c(free0: uint256, free1: uint256, free2: uint256) -> (String[20], Record, uint256):
    local0: int256 = convert(max(min(10, 35284869702508427161824326167203448612937948034280407912376624292425588084354), max((free0 % 2**160), 3)) % 100, int256)
    return "text 3711554456", Record({count: max(52567901984465373621791606062690688395817825713302175672341044538139930327176, (free2 % 2**64)), owner: 0x005201432e16DD6C2532917a92a2F48DCf40445a, open: (max(28126651445783599112590318390458280987407334452605417934496638406415510914579, 5) > 7)}), (free1 % 2**64)

@external
@view
def function52_c3663273(argument0: address, argument1: uint128, argument2: address, argument3: uint8) -> (bytes32[4], address[4]):
    local4: bytes32 = convert(convert(convert(argument0, bytes32), uint256), bytes32)
    local5: address = msg.sender
    group0: int128[3] = self._fill3(msg.sender, convert(local4, uint256))
    group1: bytes32[3] = [convert(convert(convert(argument0, bytes32), uint256), bytes32), convert(convert(argument3, uint256), bytes32), convert(convert(convert(local5, bytes32), uint256), bytes32)]
    group2: bytes32[3] = group1
    group3: address[4] = self._fill1(argument0, IMMUTABLE1)
    return self.var1["text 1644989165"], group3

@external
@view
def function8_4cc7fb72(free0: uint256, free1: uint256, free2: uint256) -> int256:
    local0: int128 = convert(block.timestamp, int128)
    local1: uint256 = block.timestamp
    local2: address = convert(keccak256(convert(free0, bytes32)), address)
    local3: uint64 = convert(max((block.timestamp % 2**128), (free1 % 2**128)) % 100, uint64)
    local4: uint128 = convert(free2, uint128)
    local5: uint256 = local1
    local6: uint256 = convert(convert(local2, bytes32), uint256)
    local7: uint8 = convert(IMMUTABLE2 % 100, uint8)
    return self.var4[IMMUTABLE0 % 1000000000]

@external
@pure
def function32_922ed402(free0: uint256, argument0: bytes32, argument1: uint256, argument2: uint8, argument3: bytes32) -> (uint128, int256):
    return convert(max(convert(argument3, uint256), convert(argument3, uint256)) % 100, uint128), convert(free0, int256)

@internal
def _function38_395f9780(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: int128, argument1: uint64, argument2: bytes32):
    local3: uint64 = convert(free0, uint64)
    local4: address = convert(keccak256(convert(free1, bytes32)), address)
    assert free2 > 7651120757821535282, "text 149890406"
    if free3 != 25474664600036074355447032003034286444364606347115785513032334676662255219110:
        raise "text 1610293019"
    for i in range(2):
        for n in range(5):
            self.result3 = n

@external
@pure
def function28_435be722(free0: uint256, free1: uint256, argument0: bool) -> (bool, uint64, address):
    return argument0, convert(free0, uint64), convert(keccak256(convert(free1, bytes32)), address)

@internal
def _function41_baa4303c(free0: uint256, free1: uint256):
    local0: address = 0x004d20Bfaf38Fd7bfa3E8b2048bF44C1514728c1
    local1: bytes4 = 0x906dde0f
    local2: int128 = -self.var7
    local3: uint256 = convert(convert(local0, bytes32), uint256)
    local4: address = local0
    local5: uint256 = convert(convert(local4, bytes32), uint256)
    local6: address = local4
    local7: int256 = convert(free0, int256)
    self.result7 = convert(block.timestamp, int128)
    self.result6 = block.timestamp

@internal
def _function3_fb1b48a1(argument0: bytes32, argument1: bytes4, argument2: bytes32):
    self.var1["text 3207457427"][convert(argument0, uint256) % 4] = 0x7498d1701452bcd1d7c17a475016098c5e2351887919e9950c5c85d0070ec2b3

@internal
@pure
def _function30_350f6414(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, argument0: bool, argument1: bytes32) -> uint128:
    local2: uint8 = convert(convert(argument1, uint256) % 100, uint8)
    local3: bool = (max(convert(argument1, uint256), 11256833262150696976812656781105457911580420640528242247605385268672756818882) > 7)
    local4: address = 0x000b724C13326CF0DDAA7D772C4d9CeF817c09A9
    local5: address = 0x002c6365D0cF3bbdc6dcE4820290faA58c693EeA
    local6: int256 = 15
    local7: bool = (convert(argument1, uint256) > 7)
    local8: int256 = unsafe_mul(convert(free0, int256), convert(free0, int256))
    local9: int256 = local6
    assert free1 != self._helper0(10494176137964670748261085959363588524489964572149706751855999521601343244242, convert(local3, uint256)), "text 3371993277"
    if free2 == ((free3 % 2**64) % 1000 + convert(local2, uint256) % 77):
        raise "text 2262375146"
    return convert(free4, uint128)

@external
def function45_6de2a8e2(free0: uint256, free1: uint256, free2: uint256, argument0: bytes32, argument1: String[20], argument2: bool, argument3: int256):
    local4: bytes32 = convert(convert(argument2, uint256), bytes32)
    local5: address = msg.sender
    if free0 > 3796940502432095293:
        raise "text 239220499"
    assert free1 == block.timestamp, "text 790498401"
    word: uint256 = block.timestamp
    self.result12 = word
    self.result13 = convert(word, uint128) + 1

@internal
@pure
def _function24_83ec3b4d(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: bytes4) -> uint8:
    local1: bytes4 = 0x27fec494
    local2: uint256 = ((37216981950361500521801762363685215900189560503912262868288753656890243946844 % 1000 + 10 % 77) % 1000 + (23778043205339830441885318567479801747868133987687690824322604313137429619572 % 1000 + (free0 % 2**128) % 77) % 77)
    assert free1 != max(33946302934059905083020409065799610142479147988662462861190258513218761047083, (free2 % 2**160)), "text 458190687"
    return convert(free3, uint8)

@external
@nonreentrant("other")
def function35_38483fbe(argument0: int256, argument1: String[20], argument2: uint8):
    self._function35_38483fbe(argument0, argument1, argument2)

@external
def __init__():
    IMMUTABLE0 = 25142970716937018176126652472519905158255620505514192137440083667309998501107
    IMMUTABLE1 = 12
    IMMUTABLE2 = 5702348891658592728363928743249473735136710875637985536986757603146387407331

@external
def __default__():
    log Event0_3bf3d965("text 4168294722", 0x000000cf, convert(IMMUTABLE0 % 100, uint128), convert(IMMUTABLE1 % 100, uint64))
