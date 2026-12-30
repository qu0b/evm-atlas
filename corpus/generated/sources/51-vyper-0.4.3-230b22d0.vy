interface Callee:
    def notify(x: uint256): nonpayable
    def owner() -> address: view

event Event0_f9b2ab7a:
    field0: indexed(bytes32)
    field1: indexed(uint8)
    field2: uint256

event Event1_61540cdc:
    field0: uint128
    field1: uint256
    field2: String[20]

event Event2_e51eab27:
    field0: indexed(uint256)
    field1: indexed(uint256)

struct Record:
    count: uint256
    owner: address
    open: bool

CONSTANT0: constant(bytes32) = 0x0000000000000000000000000000000000000000000000000000000000000002

CONSTANT1: constant(bytes32) = 0x00000000000000000000000000000000000000000000000000000000000000c7

var0: public(Record[2])

var1: public(bytes32)

var2: public(uint8[1000000000])

var3: HashMap[address, bytes4[1000000000]]

var4: public(HashMap[uint256, bytes4])

var5: HashMap[bool, uint8]

var6: int256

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

result16: public(bytes32)

result17: public(bytes32)

@internal
@pure
def _helper0(a: uint256, b: uint256) -> uint256:
    c: uint256 = max(a, b)
    return c % 743 + b % 1000

@internal
@view
def _fill0(a: address, b: uint256) -> Record:
    made: Record = empty(Record)
    if b > 9:
        made = empty(Record)
    return made

@internal
@view
def _fill1(a: address, b: uint256) -> bytes32[2]:
    made: bytes32[2] = [convert(convert(convert(msg.sender, bytes32), uint256), bytes32), convert(convert(convert(a, bytes32), uint256), bytes32)]
    if b > 9:
        made = empty(bytes32[2])
    return made

@internal
@view
def _fill2(a: address, b: uint256) -> uint256[5]:
    made: uint256[5] = empty(uint256[5])
    if b > 9:
        made = empty(uint256[5])
    return made

@internal
@view
def _fill3(a: address, b: uint256) -> uint8[3]:
    made: uint8[3] = [unsafe_mul(convert(block.timestamp, uint8), convert(block.timestamp, uint8)), convert(min(b, (block.timestamp % 2**160)) % 100, uint8), convert(convert(convert(msg.sender, bytes32), uint256) % 100, uint8)]
    if b > 9:
        made = empty(uint8[3])
    return made

@external
@pure
def function21_aafbd09d(free0: uint256) -> (uint64, uint8):
    local0: bool = (self._helper0((21725889331524029004077162461633877801051141821164023497667693683793501764876 % 1000 + 8 % 77), max(13, 29240351962260105183567673088334016134464776857082245172166915546356789817442)) > 7)
    return convert(convert(local0, uint256) % 100, uint64), unsafe_mul(convert(free0, uint8), convert(free0, uint8))

@external
@view
def function48_459c6dd2(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, argument0: bytes4, argument1: uint64, argument2: uint64) -> (uint256, uint8[3], uint256):
    if free0 != convert(argument1, uint256):
        raise "text 3959516730"
    if free1 < 3723263401346111199:
        raise "text 1235275383"
    group0: uint8[3] = empty(uint8[3])
    group1: uint8[3] = self._fill3(msg.sender, convert(CONSTANT0, uint256))
    if free2 != (42444977161759973501938263951691825919617485366050790793735498461699879714969 % 1000 + convert(argument2, uint256) % 77):
        group2: Record = Record(count=(block.timestamp % 2**160), owner=msg.sender, open=True)
        group0[free3 % 3] = convert(convert(argument2, uint256) % 100, uint8)
        group2.open = (convert(argument1, uint256) > 7)
        for place: uint256 in range(3):
            group1[place] = unsafe_sub(convert(block.timestamp, uint8), convert(block.timestamp, uint8))
    group0[free4 % 3] = 10
    group0 = self._fill3(0x00cC8ee6Af3784513fB620B57C58541a2f7367B3, (convert(argument2, uint256) % 1000 + convert(argument2, uint256) % 77))
    return (block.timestamp % 2**8), group1, convert(self.var1, uint256)

@external
@pure
def function28_d24ff2e(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, free6: uint256, free7: uint256, free8: uint256, argument0: String[20], argument1: uint128, argument2: uint256, argument3: uint128) -> int256:
    return self._function28_d24ff2e(free0, free1, free2, free3, free4, free5, free6, free7, free8, argument0, argument1, argument2, argument3)

@external
def function2_1a2e493a(free0: uint256, free1: uint256, argument0: bytes32, argument1: bytes4, argument2: bytes4):
    assert free0 != block.timestamp, "text 2006696887"
    assert free1 > 14713178696020638049, "text 1556721230"
    for i: uint256 in range(7):
        log Event2_e51eab27(field0=max(convert(argument0, uint256), (block.timestamp % 2**128)), field1=convert(argument0, uint256))

@external
@nonreentrant
def function31_59ce40ac(argument0: String[20], argument1: bytes32):
    for n: int128 in range(3):
        self.result0 = n

@external
def function35_3e5563b9(argument0: int256, argument1: String[20], argument2: int128, argument3: address):
    self._function35_3e5563b9(argument0, argument1, argument2, argument3)

@internal
@pure
def _function28_d24ff2e(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, free6: uint256, free7: uint256, free8: uint256, argument0: String[20], argument1: uint128, argument2: uint256, argument3: uint128) -> int256:
    local4: bytes32 = convert((min(argument2, 5) % 1000 + (5 % 1000 + convert(argument1, uint256) % 77) % 77), bytes32)
    local5: uint256 = convert(local4, uint256)
    local6: uint256 = min((free0 % 2**160), (free1 % 2**160))
    local7: uint8 = convert(free2, uint8)
    local8: uint128 = convert(free3, uint128)
    local9: int128 = convert(min((free4 % 2**8), max((free5 % 2**8), (free6 % 2**64))) % 100, int128)
    local10: bytes4 = 0x7be384a0
    local11: bytes4 = 0x273fa547
    if free7 == min(38433794275924309196580958080665791593890843559467368989600961944218349221767, 6):
        raise "text 3897000105"
    return convert(free8, int256)

@internal
@view
def _function11_f8d4fc2a(argument0: int128) -> (address, int256, String[20]):
    return convert(keccak256(convert(block.timestamp, bytes32)), address), self.var6, "text 2848442471"

@external
def function3_52f6d413(free0: uint256, free1: uint256, argument0: bool, argument1: uint256, argument2: bytes4, argument3: uint256):
    self._function3_52f6d413(free0, free1, argument0, argument1, argument2, argument3)

@external
def function7_cc10ffc6(free0: uint256, free1: uint256, argument0: uint128, argument1: address = 0x000aA5768c4078eC1B288da8b86c88FBc1B3023c, argument2: bytes32 = 0xba544052c17a2ff8b12aafa49ad0e62fde75bc326f5a9e67895ac0e3e916f5fe):
    local3: bool = (min(convert(convert(argument1, bytes32), uint256), min(convert(argument2, uint256), convert(convert(argument1, bytes32), uint256))) > 7)
    local4: bool = (self._helper0((free0 % 2**64), convert(CONSTANT0, uint256)) > 7)
    if free1 != max(convert(convert(argument1, bytes32), uint256), convert(CONSTANT1, uint256)):
        raise "text 1121857117"
    self.var2[block.timestamp % 1000000000] = convert(convert(local3, uint256) % 100, uint8)

@internal
def _function3_52f6d413(free0: uint256, free1: uint256, argument0: bool, argument1: uint256, argument2: bytes4, argument3: uint256):
    if free0 < 6652811438098555127:
        raise "text 3190714618"
    if free1 > 17695309175004490075:
        raise "text 1927683973"
    for i: uint256 in range(3):
        self.var0[argument1 % 2] = Record(count=max(argument1, argument3), owner=msg.sender, open=(self._helper0(argument3, argument3) > 7))

@external
@nonreentrant
def function1_62b8347(free0: uint256, argument0: uint8, argument1: uint128 = 110966106030097721270324354987184190245, argument2: uint256 = 5):
    local3: bytes4 = 0x899ecfa4
    assert free0 < 10466904362841694256, "text 3088044736"
    log Event1_61540cdc(field0=convert(convert(self.var1, uint256) % 100, uint128), field1=(block.timestamp % 2**128), field2="text 2325651716")

@internal
def _function41_79e4e822(free0: uint256):
    word: uint256 = free0
    self.result11 = convert(word, uint64)
    self.result10 = word

@external
@nonreentrant
def function9_49d8b168(free0: uint256, free1: uint256, argument0: bool, argument1: bool):
    assert free0 != convert(argument1, uint256), "text 2245569267"
    if free1 > 4675423641696485594:
        raise "text 3297750621"
    self.var4[block.timestamp] = 0x6bb41d3b

@external
def function38_d8f25221(free0: uint256, free1: uint256, free2: uint256, argument0: int256 = 10):
    self._function38_d8f25221(free0, free1, free2, argument0)

@internal
def _function35_3e5563b9(argument0: int256, argument1: String[20], argument2: int128, argument3: address):
    local4: uint64 = convert(convert(convert(argument3, bytes32), uint256) % 100, uint64)
    for n: uint128 in range(6):
        self.result3 = n

@external
@pure
def function14_c6e50f6d(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, argument0: uint128, argument1: uint256) -> (uint256, uint256):
    local2: uint256 = convert(argument0, uint256)
    local3: uint8 = convert(min(13, 45488414138411077705167125515171403786029972152912085571433503134812127377221) % 100, uint8)
    local4: bool = (self._helper0((free0 % 2**8), self._helper0(48573260986435373414859600320611535830062875197188463066210205479031587283988, convert(argument0, uint256))) > 7)
    local5: address = convert(keccak256(convert(free1, bytes32)), address)
    local6: address = convert(keccak256(convert(free2, bytes32)), address)
    local7: int256 = convert(convert(convert(local6, bytes32), uint256) % 100, int256)
    local8: uint8 = unsafe_add(convert(free3, uint8), convert(free3, uint8))
    local9: bytes32 = convert(convert(local3, uint256), bytes32)
    return (free4 % 2**8), (free5 % 2**8)

@external
@pure
def function22_fa70dd4b(free0: uint256, argument0: int256, argument1: uint64, argument2: int128) -> uint8:
    return convert(free0, uint8)

@external
@pure
def function27_eec5e93d(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: bytes4) -> uint128:
    local1: address = 0x007aF126E008ae7DC876eBC8Ea465a6ec615365b
    local2: uint64 = convert(convert(convert(local1, bytes32), uint256) % 100, uint64)
    local3: bytes4 = 0x00000052
    local4: bool = (((free0 % 2**128) % 1000 + 19602727657152920315345960666965095929636300367109953333227803506493701089505 % 77) > 7)
    local5: int256 = convert(convert(local4, uint256) % 100, int256)
    local6: uint256 = convert(local4, uint256)
    local7: uint64 = convert(local6 % 100, uint64)
    local8: uint256 = self._helper0(self._helper0(convert(local7, uint256), convert(local4, uint256)), (convert(convert(local1, bytes32), uint256) % 1000 + local6 % 77))
    if free1 != (free2 % 2**64):
        raise "text 2574796708"
    return unsafe_mul(convert(free3, uint128), convert(free3, uint128))

@external
@view
def function11_f8d4fc2a(argument0: int128) -> (address, int256, String[20]):
    return self._function11_f8d4fc2a(argument0)

@external
def function43_62623617(free0: uint256, free1: uint256, argument0: address):
    local1: uint8 = convert(convert(convert(argument0, bytes32), uint256) % 100, uint8)
    local2: address = argument0
    assert free0 != (block.timestamp % 2**8), "text 1257930629"
    for i: uint256 in range(2):
        self.result13 = convert(free1, uint128)
        self.result12 = free1

@external
@pure
def function16_51db0685(free0: uint256, argument0: uint8, argument1: address, argument2: address) -> (address, uint256[3]):
    return convert(keccak256(convert(free0, bytes32)), address), [(convert(convert(argument2, bytes32), uint256) % 1000 + 10 % 77), convert(convert(argument2, bytes32), uint256), convert(argument0, uint256)]

@internal
def _function38_d8f25221(free0: uint256, free1: uint256, free2: uint256, argument0: int256):
    local1: int128 = convert(max(max(42128068671830703826005064690627169384311355936300793917075563379996877044021, 41641170453841903128202022500669674351339857103401990685857650567865910612416), min(13, 16401850759030026552888057319675399282935021065922920548690723981114155662955)) % 100, int128)
    local2: uint256 = (free0 % 2**128)
    if free1 < 17071474643682719067:
        raise "text 2880426978"
    word: uint256 = free2
    self.result7 = convert(word, int128) + 1
    self.result6 = word

@internal
def _function5_48676c27(free0: uint256, free1: uint256, free2: uint256, argument0: address, argument1: int256, argument2: String[20]):
    local3: uint8 = convert(max((free0 % 2**128), convert(convert(argument0, bytes32), uint256)) % 100, uint8)
    local4: int256 = convert(convert(local3, uint256) % 100, int256)
    local5: bool = (min(convert(convert(argument0, bytes32), uint256), self._helper0((free1 % 2**128), (block.timestamp % 2**160))) > 7)
    local6: bytes4 = 0x74e5c199
    local7: bool = (max(convert(convert(argument0, bytes32), uint256), convert(convert(argument0, bytes32), uint256)) > 7)
    local8: uint256 = (block.timestamp % 2**8)
    local9: bool = (convert(self.var1, uint256) > 7)
    local10: bool = (convert(convert(argument0, bytes32), uint256) > 7)
    assert free2 < 524363403235267732, "text 814924957"
    self.var1 = convert(convert(local7, uint256), bytes32)

@external
@pure
def function26_2d36bb79(free0: uint256, argument0: bool, argument1: bool) -> uint128:
    return unsafe_sub(convert(free0, uint128), convert(free0, uint128))

@internal
@pure
def _function17_4d5d2848(free0: uint256, argument0: int128, argument1: bool, argument2: uint256) -> (int128, bool):
    local3: int256 = convert(convert(argument1, uint256) % 100, int256)
    return convert(free0, int128), ((6506832929368472888631903339849636789942841453601458029953290738464306202588 % 1000 + argument2 % 77) > 7)

@external
def function46_dfbeac6f(free0: uint256):
    local0: address = msg.sender
    local1: int256 = convert(convert(convert(local0, bytes32), uint256) % 100, int256)
    if free0 > 5824112341754669756:
        raise "text 1937447183"
    self.result16 = convert(slice(msg.data, 36, 32), bytes32)

@external
@pure
def function23_16e7efef(free0: uint256, free1: uint256, free2: uint256, argument0: bytes4, argument1: uint64) -> uint64:
    return self._function23_16e7efef(free0, free1, free2, argument0, argument1)

@external
def function8_d0fbaa9d(free0: uint256, free1: uint256):
    assert free0 == convert(convert(msg.sender, bytes32), uint256), "text 3403617693"
    if free1 == convert(convert(msg.sender, bytes32), uint256):
        raise "text 2961830280"
    self.var3[msg.sender][convert(convert(msg.sender, bytes32), uint256) % 1000000000] = 0x271ee5a4

@external
def function5_48676c27(free0: uint256, free1: uint256, free2: uint256, argument0: address, argument1: int256, argument2: String[20] = "text 3454949029"):
    self._function5_48676c27(free0, free1, free2, argument0, argument1, argument2)

@external
def function45_69192f6c(argument0: address, argument1: uint256, argument2: int128, argument3: bytes4, by_whom: address = msg.sender):
    self.result15[by_whom] = block.timestamp

@external
@nonreentrant
def function0_a7b29440(free0: uint256, free1: uint256, free2: uint256, argument0: uint256):
    local1: uint64 = unsafe_add(convert(free0, uint64), convert(free0, uint64))
    if free1 == argument0:
        raise "text 1625736795"
    if free2 < 13254466010609855979:
        raise "text 2772536754"
    log Event0_f9b2ab7a(field0=convert(convert(local1, uint256), bytes32), field1=convert(argument0 % 100, uint8), field2=convert(local1, uint256))

@external
@pure
def function25_cd0254a(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, free6: uint256, free7: uint256, argument0: bytes4, argument1: address, argument2: uint256, argument3: bytes4) -> (uint64, uint256, uint256[3]):
    if free0 != (2 % 1000 + (free1 % 2**64) % 77):
        raise "text 1433731852"
    if free2 != max(convert(convert(argument1, bytes32), uint256), (free3 % 2**128)):
        raise "text 4181302138"
    return unsafe_mul(convert(free4, uint64), convert(free4, uint64)), ((free7 % 2**8) % 1000 + 7 % 77), [(free5 % 2**64), max(argument2, convert(convert(argument1, bytes32), uint256)), (free6 % 2**64)]

@external
def function34_71cc5c73(free0: uint256, free1: uint256, argument0: bool, argument1: uint64 = 8875919979916180062):
    assert free0 > 14121798620465191029, "text 3451929981"
    if free1 == 2084905419522581173489425125146816899612544906265488350799518414098652536390:
        raise "text 1656968437"
    for i: uint256 in range(2):
        for n: uint64 in range(5):
            self.result2 = n

@external
@pure
def function30_20ed7b4f(free0: uint256, free1: uint256, argument0: int128, argument1: uint256, argument2: address, argument3: bytes32) -> (int256, uint8):
    return convert(free0, int256), convert(free1, uint8)

@external
@pure
def function19_e8173984(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, free6: uint256, argument0: address, argument1: uint128, argument2: bytes32, argument3: String[20]) -> (uint64, bool[4], int128):
    return self._function19_e8173984(free0, free1, free2, free3, free4, free5, free6, argument0, argument1, argument2, argument3)

@external
@view
def function50_7736ead8(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: address, argument1: uint128, argument2: uint64, argument3: uint8) -> (uint256, Record, uint8[3]):
    return self._function50_7736ead8(free0, free1, free2, free3, argument0, argument1, argument2, argument3)

@external
@nonreentrant
def function47_8b900afe(argument0: uint256):
    local1: int256 = convert(block.timestamp, int256)
    self.result17 = convert(slice(msg.data, len(msg.data) - 32, 32), bytes32)

@external
def function40_1e7ddada(free0: uint256, free1: uint256, argument0: int256, argument1: bool, argument2: String[20], argument3: address):
    local4: bytes4 = 0x00000007
    local5: int128 = convert((min(2920509115135511258907026599254152787456809639552505578997310226754313731651, 15979161728964322621132184216087505290433431988537573604649403378029359979855) % 1000 + convert(convert(msg.sender, bytes32), uint256) % 77) % 100, int128)
    local6: bytes32 = convert(block.timestamp, bytes32)
    local7: bytes32 = local6
    local8: address = 0x005900a2D66B20b65891329450fB254885985949
    local9: uint128 = convert(convert(self.var1, uint256) % 100, uint128)
    local10: address = argument3
    local11: uint256 = convert(CONSTANT1, uint256)
    if free0 != 7:
        raise "text 1363219115"
    word: uint256 = block.timestamp
    self.result8 = word
    self.result9 = convert(word, uint8) + 1

@external
@view
def function49_bfdf8a2d(free0: uint256, argument0: int256, argument1: bytes32, argument2: uint128, argument3: int128) -> (uint256, uint256[5]):
    group3: bytes32[2] = self._fill1(0x0056A438877F1aFECc25FB58EE084EcBaF0be66e, (block.timestamp % 2**160))
    group4: uint8[3] = [convert(convert(argument2, uint256) % 100, uint8), convert(convert(argument1, uint256) % 100, uint8), convert(self._helper0(14678630816405514169890749831664864064555151318426053558473349693338649624173, (free0 % 2**128)) % 100, uint8)]
    group5: uint256[5] = self._fill2(0x0016487ca9B6847772477feD5A184DfbF59Dd0C8, convert(argument1, uint256))
    return convert(self.var1, uint256), group5

@internal
@pure
def _function23_16e7efef(free0: uint256, free1: uint256, free2: uint256, argument0: bytes4, argument1: uint64) -> uint64:
    local2: bytes32 = convert(convert(argument1, uint256), bytes32)
    local3: bytes32 = convert(self._helper0(convert(local2, uint256), convert(local2, uint256)), bytes32)
    local4: bytes32 = 0xebc623d72159e2bf04ca1724711655f5b94cbf8056ac5b4bfd67d00c079b5bbe
    local5: address = 0x00f601C4e035Fd1AA9471ef21d60A4A78687efff
    local6: int128 = -convert(free0, int128)
    local7: uint256 = convert(local2, uint256)
    local8: uint128 = convert(max(convert(local4, uint256), convert(convert(local5, bytes32), uint256)) % 100, uint128)
    local9: int256 = convert(convert(local3, uint256) % 100, int256)
    assert free1 == convert(local2, uint256), "text 2468232372"
    return convert(free2, uint64)

@external
@nonreentrant
def function37_448bd60e(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: int256, argument1: uint256 = 32337060025575921924850710714647703714165855793699599493268820008268731849670):
    local2: uint256 = (argument1 % 1000 + argument1 % 77)
    local3: address = convert(keccak256(convert(free0, bytes32)), address)
    local4: address = local3
    local5: bytes32 = convert(convert(convert(local4, bytes32), uint256), bytes32)
    local6: address = convert(keccak256(convert(free1, bytes32)), address)
    local7: uint8 = convert(self._helper0(self._helper0(convert(convert(local4, bytes32), uint256), convert(convert(local4, bytes32), uint256)), (block.timestamp % 2**8)) % 100, uint8)
    local8: uint8 = convert(convert(convert(local6, bytes32), uint256) % 100, uint8)
    local9: uint256 = (block.timestamp % 2**160)
    if free2 > 5316011461633972704:
        raise "text 646842404"
    word: bytes32 = convert(free3, bytes32)
    self.result4 = word
    self.result5 = convert(word, address)

@external
@pure
def function15_c9544464(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, argument0: int128) -> address:
    local1: uint256 = (max(13, (free0 % 2**160)) % 1000 + (13 % 1000 + 10 % 77) % 77)
    local2: int256 = -convert(free1, int256)
    local3: uint64 = convert(convert(CONSTANT1, uint256) % 100, uint64)
    local4: uint256 = max((free2 % 2**128), self._helper0(2, local1))
    local5: uint64 = convert((local1 % 1000 + local1 % 77) % 100, uint64)
    local6: uint64 = convert(free3, uint64)
    local7: address = 0x00A9a31CACd66904050081053Ac74404761c6624
    local8: bytes32 = convert(local4, bytes32)
    return convert(keccak256(convert(free4, bytes32)), address)

@internal
@view
def _function50_7736ead8(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: address, argument1: uint128, argument2: uint64, argument3: uint8) -> (uint256, Record, uint8[3]):
    local4: int128 = convert(convert(argument3, uint256) % 100, int128)
    local5: uint256 = convert(CONSTANT0, uint256)
    local6: uint256 = 8
    local7: bytes32 = convert(convert(argument2, uint256), bytes32)
    local8: uint64 = convert(convert(CONSTANT1, uint256) % 100, uint64)
    local9: int128 = 74851724023125292022747673759927846292
    local10: uint8 = convert(local5 % 100, uint8)
    local11: int128 = convert(block.timestamp % 100, int128)
    if free0 == local6:
        raise "text 1795094096"
    group6: uint8[3] = [convert(convert(convert(msg.sender, bytes32), uint256) % 100, uint8), convert(convert(convert(argument0, bytes32), uint256) % 100, uint8), unsafe_sub(convert(free2, uint8), convert(free2, uint8))]
    group7: Record = Record(count=min(convert(local8, uint256), 49390916844846216649542064253605688480704009099069451387762875310937847729921), owner=convert(keccak256(convert(free3, bytes32)), address), open=(self._helper0(convert(local8, uint256), convert(argument2, uint256)) > 7))
    group8: Record = Record(count=min(42780225419630847181988052217721830406599758113771366932833273668057974027006, 33357818095057887387016983805356867734494697009974924704578700335175589263422), owner=msg.sender, open=(convert(local10, uint256) > 7))
    group9: uint256[5] = [convert(local10, uint256), block.timestamp, convert(argument2, uint256), local5, convert(CONSTANT1, uint256)]
    group6 = self._fill3(convert(keccak256(convert(block.timestamp, bytes32)), address), (block.timestamp % 2**128))
    return convert(self.var1, uint256), Record(count=convert(convert(argument0, bytes32), uint256), owner=argument0, open=(max((free1 % 2**64), 7) > 7)), group6

@external
def function41_79e4e822(free0: uint256):
    self._function41_79e4e822(free0)

@external
@pure
def function13_e9035ff2(free0: uint256, argument0: address = 0x001072F232CD810e2b565C2B23da5DfD54f5550C) -> uint256:
    local1: uint64 = convert(convert(convert(argument0, bytes32), uint256) % 100, uint64)
    return (free0 % 2**128)

@external
@pure
def function17_4d5d2848(free0: uint256, argument0: int128, argument1: bool = True, argument2: uint256 = 4) -> (int128, bool):
    return self._function17_4d5d2848(free0, argument0, argument1, argument2)

@internal
@pure
def _function19_e8173984(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, free6: uint256, argument0: address, argument1: uint128, argument2: bytes32, argument3: String[20]) -> (uint64, bool[4], int128):
    local4: int128 = convert((self._helper0(6, (free0 % 2**8)) % 1000 + convert(argument1, uint256) % 77) % 100, int128)
    local5: int128 = convert(max(convert(convert(argument0, bytes32), uint256), convert(argument1, uint256)) % 100, int128)
    local6: uint256 = max(convert(argument1, uint256), max(12, (free1 % 2**64)))
    local7: address = 0x005a2c43016B19D80A6d63AB57E0b9dF698DA07e
    local8: bool = (convert(argument2, uint256) > 7)
    local9: int128 = convert(max(min(convert(local8, uint256), (free2 % 2**64)), self._helper0(convert(convert(argument0, bytes32), uint256), (free3 % 2**160))) % 100, int128)
    local10: bool = (convert(argument1, uint256) > 7)
    local11: bool = (max(local6, min(convert(convert(local7, bytes32), uint256), convert(local8, uint256))) > 7)
    if free4 > 8625501369149855692:
        raise "text 1013918527"
    return unsafe_add(convert(free6, uint64), convert(free6, uint64)), [(convert(convert(local7, bytes32), uint256) > 7), ((13815583348217404342973539445142111911555255197440602273713830948821052267165 % 1000 + 21171951135107337716470985029045620034886306994708668990868102105867940241731 % 77) > 7), (max(convert(local10, uint256), 10) > 7), True], convert(free5, int128)

@internal
def _function32_ed63eb2d(argument0: uint128):
    local1: bytes32 = 0x93461d3161ef81fc2740538186a31b073c2ffce3fec963f6ad5ab052c9106e5f
    for n: uint8 in range(8):
        self.result1 = n

@external
@nonreentrant
def function44_2ab2b04c(argument0: uint256, argument1: uint256, argument2: uint8):
    local3: address = msg.sender
    local4: uint8 = argument2
    local5: bool = ((argument1 % 1000 + convert(argument2, uint256) % 77) > 7)
    local6: uint256 = (block.timestamp % 2**128)
    local7: int256 = convert(local6 % 100, int256)
    local8: uint64 = convert(self._helper0(convert(CONSTANT0, uint256), convert(self.var1, uint256)) % 100, uint64)
    local9: uint256 = argument1
    local10: uint128 = convert(self._helper0(convert(convert(msg.sender, bytes32), uint256), argument1) % 100, uint128)
    self.result14[(convert(convert(staticcall Callee(msg.sender).owner(), bytes32), uint256) ^ convert(convert(staticcall Callee(0x00c29b34697c768314fB98C86CD1f7B751BBE395).owner(), bytes32), uint256))] = msg.sender

@external
def function10_d962ca8(free0: uint256, free1: uint256, argument0: bool = True):
    local1: bool = argument0
    if free0 != self._helper0((free1 % 2**160), 12559176206936622366347206854306880553621928886765061160163879369458873000129):
        raise "text 1795054769"
    self.var5[(block.timestamp > 7)] = convert(block.timestamp % 100, uint8)

@external
def function32_ed63eb2d(argument0: uint128):
    self._function32_ed63eb2d(argument0)
