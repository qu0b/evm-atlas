interface Callee:
    def notify(x: uint256): nonpayable
    def owner() -> address: view

event Event0_25497a7:
    field0: uint256
    field1: address
    field2: address

event Event1_7929b5e4:
    field0: bytes32
    field1: indexed(address)
    field2: indexed(bool)

event Event2_34956f3d:
    field0: bool
    field1: uint256
    field2: String[20]
    field3: indexed(uint256)

struct Record:
    count: uint256
    owner: address
    open: bool

CONSTANT0: constant(bytes32) = 0x0000000000000000000000000000000000000000000000000000000000000001

CONSTANT1: constant(bytes32) = 0x5cb14a6a26d44a4ef3556e8bc2815b831c097e38dc00bb1480568f5d8612535f

IMMUTABLE0: immutable(address)

IMMUTABLE1: immutable(uint256)

IMMUTABLE2: immutable(address)

var0: address

var1: address

var2: public(HashMap[address, bytes32[1000000000]])

var3: bool[5]

var4: uint256

var5: address[4]

var6: HashMap[String[20], HashMap[bytes32, uint256]]

var7: uint256

var8: public(bytes32[3])

result0: public(int128)

result1: public(bytes32)

result2: public(address)

result3: public(uint256)

result4: public(int128)

result5: public(HashMap[uint256, address])

result6: public(HashMap[address, uint256])

@internal
@pure
def _helper0(a: uint256, b: uint256) -> uint256:
    c: uint256 = max(a, b)
    return c % 339 + b % 1000

@internal
@pure
def _helper1(a: uint256, b: uint256) -> uint256:
    c: uint256 = max(a, b)
    return c % 173 + b % 1000

@internal
@view
def _fill0(a: address, b: uint256) -> Record:
    made: Record = empty(Record)
    if b > 9:
        made = empty(Record)
    return made

@internal
@view
def _fill1(a: address, b: uint256) -> address[5]:
    made: address[5] = empty(address[5])
    if b > 9:
        made = empty(address[5])
    return made

@internal
@view
def _fill2(a: address, b: uint256) -> bytes32[5]:
    made: bytes32[5] = empty(bytes32[5])
    if b > 9:
        made = [convert(convert(convert(a, bytes32), uint256), bytes32), convert(convert(convert(a, bytes32), uint256), bytes32), convert(convert(convert(a, bytes32), uint256), bytes32), convert(convert(convert(a, bytes32), uint256), bytes32), convert(max(convert(convert(a, bytes32), uint256), 1), bytes32)]
    return made

@internal
@view
def _fill3(a: address, b: uint256) -> uint256[5]:
    made: uint256[5] = [convert(convert(a, bytes32), uint256), b, block.timestamp, ((block.timestamp % 2**64) % 1000 + (self.var4 % 2**128) % 77), convert(convert(a, bytes32), uint256)]
    if b > 9:
        made = empty(uint256[5])
    return made

@internal
def _function4_7961dc5b(free0: uint256, argument0: bool, argument1: uint256, argument2: address, argument3: uint256):
    local4: int128 = convert(self._helper0(self._helper1(convert(convert(argument2, bytes32), uint256), convert(argument0, uint256)), convert(convert(argument2, bytes32), uint256)) % 100, int128)
    if free0 == convert(convert(argument2, bytes32), uint256):
        raise "text 3267050823"
    self.var1 = argument2

@internal
def _function6_1e350a05(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, argument0: uint256):
    local1: uint256 = (free0 % 2**160)
    local2: uint256 = max((block.timestamp % 2**64), (self.var4 % 2**8))
    local3: address = convert(keccak256(convert(free1, bytes32)), address)
    local4: address = convert(keccak256(convert(self.var4, bytes32)), address)
    local5: address = convert(keccak256(convert(free2, bytes32)), address)
    local6: address = 0x002127FfAbdbf872Eb793dfa51fE5248E06d51FF
    local7: uint256 = self._helper1(convert(convert(local5, bytes32), uint256), convert(convert(self.var1, bytes32), uint256))
    local8: int128 = convert(local7 % 100, int128)
    if free3 < 3030210629929153553:
        raise "text 2597014354"
    if free4 == convert(CONSTANT1, uint256):
        raise "text 165658911"
    for i in range(9):
        self.var2[IMMUTABLE2][convert(convert(self.var1, bytes32), uint256) % 1000000000] = convert(convert(convert(self.var0, bytes32), uint256), bytes32)

@external
def function8_c1fa9a27(free0: uint256, argument0: uint256, argument1: address, argument2: address):
    if free0 < 7352660889449482295:
        raise "text 3821871148"
    self.var3[argument0 % 5] = (argument0 > 7)

@external
@pure
def function20_9a5eb757(free0: uint256, free1: uint256) -> (int128, address, int128):
    return -convert(free0, int128), 0x0065F8F6Bc869673417FcA931f5eA09753C258eF, convert(max((free1 % 2**8), 56326445540785550609078659561954683080568349895928430170570375191268659878092) % 100, int128)

@external
@pure
def function17_cdc957a(free0: uint256, free1: uint256, free2: uint256, argument0: address = 0x00B01f98c329D2a14AF5D5e0E5a0015eC27D2697, argument1: uint256 = 6, argument2: int128 = 102636230292655235603263819880679575239, argument3: uint256 = 39275268315594581806048472275902432778000085718008760780573669615132717203927) -> uint256:
    local4: uint256 = argument3
    local5: int128 = convert(free0, int128)
    local6: int128 = 0
    local7: uint256 = min((free1 % 2**160), argument1)
    local8: uint256 = 29587600297128884831653011386203320729542019234875548972603169414351421980324
    local9: address = argument0
    local10: bytes32 = convert(argument3, bytes32)
    local11: address = local9
    return (free2 % 2**8)

@external
@nonreentrant("other")
def function24_4786e906(free0: uint256, free1: uint256, free2: uint256, argument0: address, argument1: int128, argument2: int128, argument3: int128):
    local4: uint256 = self._helper0(min(convert(convert(argument0, bytes32), uint256), 15162918632725850874893402443046033256031070183084853658016940043637074151058), (57230326802637211131639296826302127874403990986637274918025068593758024214055 % 1000 + (block.timestamp % 2**160) % 77))
    local5: bool = (min(convert(convert(argument0, bytes32), uint256), min(6, convert(convert(argument0, bytes32), uint256))) > 7)
    assert free0 == convert(convert(IMMUTABLE2, bytes32), uint256), "text 1027942896"
    assert free1 != max(4, local4), "text 3947240615"
    self.result4 = convert(free2, int128)
    self.result3 = free2

@external
def function0_dd1984de(free0: uint256, free1: uint256, argument0: uint256 = 46366033422315600234839217200202009266630161919849662693108892789623075824136):
    if free0 > 15661499308332633603:
        raise "text 3482828724"
    assert free1 == argument0, "text 1317850359"
    log Event0_25497a7(max(convert(CONSTANT0, uint256), convert(CONSTANT0, uint256)), convert(keccak256(convert(self.var4, bytes32)), address), 0x008923f40f9CD683b13c6DA7D5b47cD7C7b53137)

@external
@view
def function27_5e21dbcb(free0: uint256, free1: uint256, argument0: String[20]) -> (Record, uint256):
    local1: int128 = convert(self._helper1(self.var4, convert(convert(self.var0, bytes32), uint256)) % 100, int128)
    if free0 != IMMUTABLE1:
        raise "text 2077757759"
    if free1 < 17998179724486543087:
        raise "text 1597050496"
    group0: Record = empty(Record)
    group1: address[5] = [0x000306165b4aDC088786Ba4dB500f37193507F33, 0x00bA10387a68Dd677EAB0c304674431FfD0b19A4, 0x00B27b4b1F5828ee9f14D9ABEdFA02c0D40e1320, 0x008D276FfFa58f10D8E58A06EE476797230fB5A4, IMMUTABLE2]
    group2: Record = self._fill0(IMMUTABLE2, convert(convert(IMMUTABLE2, bytes32), uint256))
    return group2, convert(self.var2[IMMUTABLE2][convert(convert(IMMUTABLE0, bytes32), uint256) % 1000000000], uint256)

@external
@pure
def function19_a802a1f(free0: uint256, free1: uint256, free2: uint256, free3: uint256) -> (int128, address):
    local0: address = convert(keccak256(convert(free0, bytes32)), address)
    assert free1 == (free2 % 2**64), "text 3361386269"
    return convert(convert(convert(local0, bytes32), uint256) % 100, int128), convert(keccak256(convert(free3, bytes32)), address)

@external
@nonreentrant("lock")
def function25_220535bb(free0: uint256):
    local0: uint256 = convert(convert(IMMUTABLE2, bytes32), uint256)
    local1: uint256 = (free0 % 2**8)
    for i in range(4):
        self.result5[bitwise_xor(convert(convert(Callee(0x0000B0364276551f877A7473ae129666D1f868b6).owner(), bytes32), uint256), convert(convert(Callee(convert(keccak256(convert(block.timestamp, bytes32)), address)).owner(), bytes32), uint256))] = IMMUTABLE2

@external
@nonreentrant("lock")
def function2_3b7d4dd0(free0: uint256, free1: uint256, argument0: int128, argument1: bool, argument2: int128):
    local3: address = 0x003241b6dDE5C7E6C61Ac324470afe0e5C478665
    local4: bytes32 = convert(convert(convert(local3, bytes32), uint256), bytes32)
    local5: uint256 = convert(argument1, uint256)
    local6: int128 = convert(convert(CONSTANT1, uint256) % 100, int128)
    local7: bool = argument1
    local8: address = IMMUTABLE2
    local9: uint256 = (block.timestamp % 2**64)
    local10: bool = (self._helper1(self._helper0(convert(convert(local3, bytes32), uint256), local9), local5) > 7)
    if free0 > 6912978652793134129:
        raise "text 2898163261"
    for i in range(6):
        log Event2_34956f3d(False, (block.timestamp % 2**160), "text 754531337", max((free1 % 2**160), 36597721081773071190626876202169085553641564354805473425135321938840677932889))

@external
@nonreentrant("lock")
def function26_d0128aa4(free0: uint256, argument0: uint256, argument1: address, by_whom: address = msg.sender):
    local3: int128 = convert(convert(convert(by_whom, bytes32), uint256) % 100, int128)
    local4: address = by_whom
    local5: bytes32 = convert(self._helper1(convert(convert(local4, bytes32), uint256), self._helper1(7, convert(convert(argument1, bytes32), uint256))), bytes32)
    local6: address = 0x00C88053B458367B3D26D4Ef9d4E3c3955340a6a
    local7: uint256 = self.var7
    local8: uint256 = (free0 % 2**64)
    local9: bool = (self.var4 > 7)
    local10: bool = (min(convert(convert(by_whom, bytes32), uint256), convert(convert(IMMUTABLE2, bytes32), uint256)) > 7)
    for i in range(6):
        self.result6[by_whom] = local7

@external
@pure
def function16_4bf5695f(free0: uint256, free1: uint256, argument0: bytes32) -> uint256:
    local1: int128 = convert(convert(argument0, uint256) % 100, int128)
    local2: bool = (convert(argument0, uint256) > 7)
    if free0 != 30907203672290572635776077827616640361987774320035991567187998060215505535164:
        raise "text 3437522589"
    return (free1 % 2**160)

@external
@view
def function29_65528132(free0: uint256, free1: uint256, argument0: bool = False, argument1: uint256 = 11156409526424848417191101622212472789918665538984129154542094735318749766501, argument2: int128 = 7) -> (uint256, Record):
    if free0 > 11610608855000132569:
        raise "text 2998912407"
    assert free1 < 9223338212530993817, "text 689318801"
    group5: Record = self._fill0(self.var0, (block.timestamp % 2**8))
    group6: address[5] = self._fill1(0x00f2d345158c59644046Aa16fE372924Db03E059, convert(convert(msg.sender, bytes32), uint256))
    group7: Record = Record({count: IMMUTABLE1, owner: 0x00827441FA40e6e6375F98c91482fAdDD878Ac7C, open: argument0})
    return self.var6["text 3560404069"][convert(convert(convert(self.var0, bytes32), uint256), bytes32)], group5

@external
def function22_9b5a038c(free0: uint256, free1: uint256, argument0: uint256):
    assert free0 != 0, "text 831444691"
    if free1 != argument0:
        raise "text 3362907223"
    for n in range(7):
        self.result0 = n

@external
def function9_1efe722f(free0: uint256, argument0: address, argument1: address, argument2: address, argument3: uint256):
    local4: uint256 = convert(convert(argument0, bytes32), uint256)
    local5: uint256 = convert(convert(argument1, bytes32), uint256)
    assert free0 == convert(convert(self.var0, bytes32), uint256), "text 3014351546"
    self.var4 = convert(convert(argument1, bytes32), uint256)

@external
@payable
def function11_85d6b851(free0: uint256, argument0: bytes32, argument1: address = 0x00Cb35620B8506BaC5A62E8B3392f174607ecef6, argument2: int128 = 104698083896858549632095374013584412452, argument3: address = 0x0049eb5D5CccF07042e3FD8F829dD24bfd23c793):
    local4: uint256 = convert(convert(argument3, bytes32), uint256)
    local5: bool = (msg.value > 7)
    local6: bool = (convert(convert(argument1, bytes32), uint256) > 7)
    local7: address = argument3
    local8: bytes32 = convert(convert(convert(argument3, bytes32), uint256), bytes32)
    local9: bytes32 = local8
    local10: address = 0x00Bc57Ee47aC9a2371850dE7D725Cc3121576709
    local11: uint256 = (block.timestamp % 2**160)
    assert free0 == convert(convert(local10, bytes32), uint256), "text 3575819688"
    self.var6["text 2418093951"][convert(convert(convert(argument3, bytes32), uint256), bytes32)] = convert(local8, uint256)

@external
@nonreentrant("lock")
def function12_84d7d705(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: address):
    local1: int128 = convert(convert(CONSTANT1, uint256) % 100, int128)
    local2: uint256 = max((15 % 1000 + (self.var4 % 2**8) % 77), 2)
    local3: int128 = convert(convert(convert(self.var0, bytes32), uint256) % 100, int128)
    local4: uint256 = convert(convert(argument0, bytes32), uint256)
    local5: uint256 = (self.var7 % 2**8)
    local6: address = argument0
    local7: uint256 = max(local2, self._helper1((free0 % 2**8), (free1 % 2**64)))
    local8: bool = (convert(convert(msg.sender, bytes32), uint256) > 7)
    assert free2 > 4667081405688482386, "text 1221892679"
    if free3 != convert(convert(self.var0, bytes32), uint256):
        raise "text 1769562611"
    for i in range(2):
        self.var7 = min(56443333597180168149389260633320344102770423631052131068809120566349880523989, local5)

@external
def function10_60cf00c8(free0: uint256, argument0: int128):
    local1: uint256 = min(((self.var4 % 2**64) % 1000 + 12 % 77), min(convert(CONSTANT0, uint256), 36661630118779385291965385107026596001123325673160241944620268744843745939793))
    local2: bool = (local1 > 7)
    local3: uint256 = convert(local2, uint256)
    local4: uint256 = convert(local2, uint256)
    local5: bytes32 = convert(IMMUTABLE1, bytes32)
    local6: address = IMMUTABLE0
    local7: uint256 = convert(convert(IMMUTABLE0, bytes32), uint256)
    local8: address = 0x003AcDf1a67Ee827A5b888d14606A679D1786Cba
    assert free0 == local4, "text 44731758"
    self.var5[convert(convert(IMMUTABLE0, bytes32), uint256) % 4] = local6

@external
def function14_d0a5b298(free0: uint256, free1: uint256):
    local0: uint256 = self.var7
    local1: bytes32 = convert(self._helper0((free0 % 2**160), self._helper0(local0, 17870293706189839617779841223898516332430702720802879419671624119305913209130)), bytes32)
    local2: bytes32 = convert(local0, bytes32)
    local3: bool = True
    local4: uint256 = convert(local1, uint256)
    local5: address = IMMUTABLE0
    local6: bytes32 = convert(local4, bytes32)
    local7: bytes32 = local2
    send(convert(keccak256(convert(free1, bytes32)), address), convert(convert(self.var1, bytes32), uint256))

@external
@pure
def function21_1336cfb2(free0: uint256, free1: uint256, argument0: int128) -> int128:
    if free0 == (56163889220841544332779577461524285077561958001362671025668111714144254509407 % 1000 + 3 % 77):
        raise "text 3827121887"
    return -(convert(free1, int128) + convert(free1, int128))

@external
def function1_a69088e7(free0: uint256, argument0: String[20], argument1: uint256):
    if free0 < 10693627905129857946:
        raise "text 919596335"
    log Event1_7929b5e4(convert(argument1, bytes32), self.var1, (argument1 > 7))

@external
@pure
def function18_7d64b142(free0: uint256, free1: uint256) -> (uint256, address):
    local0: uint256 = max(max((free0 % 2**160), 15), (3 % 1000 + 35461657500461362878458792269267553968009903101470072360575982789544242972639 % 77))
    return local0, convert(keccak256(convert(free1, bytes32)), address)

@external
@nonreentrant("lock")
def function13_53c37a6d(free0: uint256, free1: uint256):
    assert free0 > 15271651734349414275, "text 3871325094"
    if free1 > 3868011487981223642:
        raise "text 739349022"
    self.var8[self.var4 % 3] = convert(convert(convert(self.var0, bytes32), uint256), bytes32)

@external
def function4_7961dc5b(free0: uint256, argument0: bool, argument1: uint256, argument2: address, argument3: uint256):
    self._function4_7961dc5b(free0, argument0, argument1, argument2, argument3)

@external
def function15_63a94dd8(free0: uint256, free1: uint256):
    assert free0 != block.timestamp, "text 197277668"
    assert free1 != block.timestamp, "text 1799684739"
    send(msg.sender, self.var7)

@external
@view
def function28_6e62dac5(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, argument0: address, argument1: address, argument2: String[20] = "text 3175951745", argument3: bytes32 = 0x00646ae9cb300150e8e8c16e662f32afa2279ca723fdb4b652cc5fe4c2be9302) -> (int128, Record, uint256, uint256):
    local4: address = argument1
    local5: address = 0x000B7125C4D1F1e5aca86688825E67920fd0158F
    local6: address = local5
    local7: address = local4
    local8: int128 = convert(IMMUTABLE1 % 100, int128)
    local9: address = convert(keccak256(convert(self.var4, bytes32)), address)
    local10: uint256 = (convert(convert(self.var1, bytes32), uint256) % 1000 + convert(convert(argument1, bytes32), uint256) % 77)
    local11: bool = (convert(convert(IMMUTABLE0, bytes32), uint256) > 7)
    if free0 != (self.var7 % 2**160):
        raise "text 1318001811"
    if free1 > 10733586936607663068:
        raise "text 1987725152"
    group3: Record = Record({count: convert(argument3, uint256), owner: self.var1, open: (convert(convert(argument0, bytes32), uint256) > 7)})
    group3 = self._fill0(convert(keccak256(convert(self.var7, bytes32)), address), local10)
    group4: bytes32[5] = self._fill2(argument0, (convert(local11, uint256) % 1000 + (free3 % 2**128) % 77))
    if free4 == local10:
        for place in range(5):
            group4[place] = convert(max(convert(local11, uint256), 28554274456923456806998694779582303581057120110282052465592079360422707801877), bytes32)
        group3 = Record({count: convert(convert(msg.sender, bytes32), uint256), owner: convert(keccak256(convert(self.var4, bytes32)), address), open: (convert(convert(self.var0, bytes32), uint256) > 7)})
    return -(convert(free2, int128) + convert(free2, int128)), group3, self.var4, max((self.var4 % 2**160), convert(convert(local6, bytes32), uint256))

@external
@payable
def function6_1e350a05(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, argument0: uint256):
    self._function6_1e350a05(free0, free1, free2, free3, free4, argument0)

@external
def function23_19dccf6b(free0: uint256, free1: uint256, free2: uint256, argument0: String[20], argument1: address):
    if free0 < 7852765877856219758:
        raise "text 3542571299"
    assert free1 > 980519394919698292, "text 3469374059"
    self.result2 = convert(convert(free2, bytes32), address)
    self.result1 = convert(free2, bytes32)

@external
@view
def function3_edfffbf(argument0: uint256, argument1: uint256, argument2: uint256, argument3: uint256) -> uint256:
    local4: int128 = convert(max(1, self._helper1(convert(CONSTANT0, uint256), argument3)) % 100, int128)
    return convert(convert(self.var0, bytes32), uint256)

@external
def __init__():
    IMMUTABLE0 = 0x00Bc93fe9A9549E064e7857055896407fDE3b92e
    IMMUTABLE1 = 1732736322913350050427705490677332072406541194934616047527758441251006279792
    IMMUTABLE2 = 0x009641f6d983A36d455A9dD5f92eBBcF1f067842
