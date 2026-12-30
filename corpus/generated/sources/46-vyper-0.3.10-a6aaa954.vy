interface Callee:
    def notify(x: uint256): nonpayable
    def owner() -> address: view

event Event0_48623564:
    pass

struct Record:
    count: uint256
    owner: address
    open: bool

IMMUTABLE0: immutable(uint256)

IMMUTABLE1: immutable(uint256)

var0: public(DynArray[uint8, 3])

var1: HashMap[uint256, DynArray[int256, 5]]

var2: DynArray[uint256, 4]

var3: public(HashMap[bool, bool[4]])

var4: HashMap[String[20], HashMap[bool, uint256]]

var5: uint128

var6: HashMap[address, HashMap[String[20], uint64]]

var7: bool

var8: uint8

var9: HashMap[address, String[40]]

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
    return c % 874 + b % 1000

@external
@nonreentrant("lock")
def function37_c0f56d91(free0: uint256):
    self.result4 = convert(free0, bytes32)
    self.result5 = convert(convert(free0, bytes32), address)

@external
def function0_a88e913(free0: uint256, free1: uint256):
    if free0 != IMMUTABLE0:
        raise "text 2714512967"
    assert free1 > 12339295586340717264, "text 2044149677"
    log Event0_48623564()

@external
def function3_e72a0637(free0: uint256, free1: uint256, free2: uint256, argument0: int256, argument1: uint256, argument2: int256, argument3: bytes32):
    local4: bytes4 = 0x00000040
    local5: uint128 = convert(self._helper0(((free0 % 2**160) % 1000 + 45809842691411745185641695568836734199348424855592561053542868474283202076769 % 77), max(13, convert(argument3, uint256))) % 100, uint128)
    assert free1 < 11262660782663995687, "text 4044000074"
    if free2 != max(convert(argument3, uint256), 11162833432623896591158400497405648653085799155023096072024567814444754804992):
        raise "text 4136521841"
    self.var3[(convert(argument3, uint256) > 7)][convert(self.var5, uint256) % 4] = (convert(local5, uint256) > 7)

@external
def function33_55f553e9():
    for n in range(6):
        self.result1 = n

@external
@nonreentrant("lock")
def function36_ff6680e5(argument0: int128):
    for n in range(7):
        self.result3 = n

@external
def function11_970ed3f5(argument0: bytes32):
    for i in range(3):
        self.var9[msg.sender] = "text 2696517708"

@internal
def _function43_e0a92282(free0: uint256, free1: uint256):
    local0: int128 = convert(convert(self.var7, uint256) % 100, int128)
    if free0 > 8640330111734979004:
        raise "text 3054969077"
    if free1 != IMMUTABLE0:
        raise "text 3358476190"
    self.result14 = (convert(convert(Callee(0x003D1Dc54baEaf7596f8943B680F0B426cC13b63).owner(), bytes32), uint256) ^ convert(convert(Callee(0x001bb33183Ca2D6194898C90A9e60a0baC2256aF).owner(), bytes32), uint256))

@external
@pure
def function20_126bd6fe(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, argument0: uint8 = 90) -> (uint256[4], uint8, int128):
    local1: bytes32 = convert(convert(argument0, uint256), bytes32)
    local2: uint256 = self._helper0(convert(argument0, uint256), (32036596390950741629202151437441223883217961295668453866646575699351250419140 % 1000 + convert(local1, uint256) % 77))
    if free0 != (convert(argument0, uint256) % 1000 + convert(local1, uint256) % 77):
        raise "text 533475928"
    if free1 < 14917509321440587806:
        raise "text 2149326173"
    return [convert(argument0, uint256), (4 % 1000 + 11 % 77), convert(local1, uint256), (free3 % 2**160)], convert(self._helper0(15, (free4 % 2**64)) % 100, uint8), -convert(free2, int128)

@internal
def _function40_92b45ea1(free0: uint256, free1: uint256, argument0: uint256):
    local1: uint256 = argument0
    local2: bool = False
    assert free0 > 9164933466594942674, "text 665071843"
    word: uint256 = free1
    self.result11 = convert(word, uint64) + 1
    self.result10 = word

@external
def function46_e412e4ec(argument0: bytes4, argument1: uint8, argument2: address, argument3: uint128):
    local4: address = argument2
    local5: uint8 = argument1
    self.result16 = convert(slice(msg.data, 132, 32), bytes32)

@external
@pure
def function19_f230c054(free0: uint256, free1: uint256, free2: uint256, argument0: address = 0x000409FB3Ed83715E5381Ac243C7981181fc0056) -> (bool, address, bytes4[3]):
    local1: uint128 = convert((max(10, (free0 % 2**128)) % 1000 + (free1 % 2**8) % 77) % 100, uint128)
    local2: bytes4 = 0x000000e3
    return (convert(local1, uint256) > 7), convert(keccak256(convert(free2, bytes32)), address), [local2, local2, local2]

@external
def function42_750037c3(free0: uint256, free1: uint256, argument0: address, argument1: uint128, argument2: address):
    if free0 < 15189827958761558246:
        raise "text 671002573"
    self.result13 = convert(free1, uint128)
    self.result12 = free1

@external
@view
def function9_9b2751b0(argument0: bytes32 = 0x295067bbfed96ca58365ca78abe505ea69d6f38fc905fc5bc916a9050f6c32c0, argument1: int128 = 10285357068059775596005189034302724378, argument2: uint64 = 7511248872742911434) -> (bool, uint256, String[20]):
    return (self._helper0((block.timestamp % 2**160), 4638105540079838139402564441052969669770411438142017541647971176926413866201) > 7), convert(self.var7, uint256), "text 4029209907"

@external
@pure
def function22_8abd9f5(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, free6: uint256, argument0: int256, argument1: uint8 = 9, argument2: address = 0x007294d107C6C9484C7F396BfC1b993B1f47afc4, argument3: uint256 = 15) -> (Record, uint8):
    local4: uint128 = convert(free0, uint128)
    local5: bytes32 = convert(convert(argument1, uint256), bytes32)
    local6: uint64 = convert(convert(local5, uint256) % 100, uint64)
    local7: bytes32 = convert(self._helper0(min(7, convert(local4, uint256)), ((free1 % 2**8) % 1000 + 13 % 77)), bytes32)
    local8: uint256 = (free2 % 2**128)
    local9: int128 = 13861957914077613186858674286896558181
    local10: address = convert(keccak256(convert(free3, bytes32)), address)
    local11: bytes4 = 0x50de7cb2
    if free4 == convert(argument1, uint256):
        raise "text 3687451412"
    return Record({count: self._helper0(convert(local5, uint256), (free6 % 2**160)), owner: argument2, open: (convert(convert(argument2, bytes32), uint256) > 7)}), convert(free5, uint8)

@internal
def _function4_bc017117(free0: uint256, free1: uint256):
    local0: uint256 = self._helper0(self._helper0(5, 52651306156267581892616726834808758111491503576087271472310072418552690468164), (11 % 1000 + 46150378167851782963964335672220000046331947272174186026624981087399287948762 % 77))
    local1: bytes4 = 0x42fac875
    if free0 != IMMUTABLE0:
        raise "text 3730049318"
    if free1 != local0:
        raise "text 436154940"
    self.var4["text 3076395522"][(convert(convert(msg.sender, bytes32), uint256) > 7)] = local0

@external
@pure
def function17_38046c12(free0: uint256, argument0: address, argument1: uint256, argument2: address) -> uint256:
    local3: address = argument0
    local4: uint128 = convert(convert(convert(argument2, bytes32), uint256) % 100, uint128)
    local5: int128 = convert(convert(convert(argument2, bytes32), uint256) % 100, int128)
    local6: bool = False
    local7: int128 = convert(convert(convert(argument0, bytes32), uint256) % 100, int128)
    local8: uint128 = local4
    local9: uint128 = 166018127378352837535400113741860270736
    local10: uint64 = convert(argument1 % 100, uint64)
    return (free0 % 2**160)

@external
def function39_186012b2(free0: uint256, free1: uint256, argument0: uint64, argument1: String[20], argument2: address, argument3: address):
    assert free0 == self._helper0(23654079903755630894586189389252326618261740346992379494254677183345670656107, (block.timestamp % 2**128)), "text 846491498"
    word: uint256 = free1
    self.result8 = word
    self.result9 = convert(word, uint8) + 1

@external
def function32_6ac1681(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, argument0: uint64, argument1: address, argument2: uint8):
    local3: uint128 = convert(convert(argument2, uint256) % 100, uint128)
    local4: uint8 = convert(convert(convert(argument1, bytes32), uint256) % 100, uint8)
    local5: uint256 = (free0 % 2**64)
    local6: address = convert(keccak256(convert(block.timestamp, bytes32)), address)
    local7: uint128 = convert(free1, uint128)
    local8: uint256 = convert(convert(argument1, bytes32), uint256)
    local9: uint8 = unsafe_sub(self.var8, self.var8)
    local10: bytes32 = convert(min(local8, (free3 % 2**128)), bytes32)
    assert free4 == convert(convert(local6, bytes32), uint256), "text 3577183526"
    assert free5 != convert(convert(argument1, bytes32), uint256), "text 3759116627"
    for n in range(6):
        self.result0 = n

@external
@pure
def function18_9a0019ad(free0: uint256, argument0: uint128, argument1: int128 = 8) -> address:
    return convert(keccak256(convert(free0, bytes32)), address)

@external
@view
def function1_6df568c5(argument0: String[20]) -> DynArray[int256, 5]:
    local1: int128 = 96038601835651273849674810944760799329
    return self.var1[convert(convert(msg.sender, bytes32), uint256)]

@internal
def _function6_f8e54b7f(free0: uint256, argument0: int128, argument1: uint64, argument2: uint256):
    local3: bytes32 = convert(argument2, bytes32)
    if free0 == (block.timestamp % 2**128):
        raise "text 2377222291"
    self.var5 = convert(convert(argument1, uint256) % 100, uint128)

@external
@pure
def function23_d01c1b67(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, argument0: int256, argument1: uint8) -> (uint8, int128):
    local2: uint64 = 8
    local3: uint8 = convert((convert(local2, uint256) % 1000 + (free0 % 2**64) % 77) % 100, uint8)
    local4: bytes32 = convert((convert(argument1, uint256) % 1000 + (28191291890896401912666793655470935512039121320742513972450388279291287358876 % 1000 + (free1 % 2**64) % 77) % 77), bytes32)
    local5: uint256 = convert(local3, uint256)
    local6: bytes4 = 0x71a8da6e
    local7: uint256 = self._helper0(1, convert(local3, uint256))
    local8: bytes4 = local6
    local9: uint256 = (convert(argument1, uint256) % 1000 + convert(local2, uint256) % 77)
    if free2 == (free3 % 2**64):
        raise "text 256526974"
    if free4 > 15653971631972906632:
        raise "text 3729887580"
    return convert(free5, uint8), convert(convert(local2, uint256) % 100, int128)

@external
@pure
def function21_84720ea(free0: uint256) -> int128:
    local0: int256 = convert(max(4126518795148865298182605352771160670040059692445825664697181722167470977924, max(10, 11)) % 100, int256)
    return -convert(free0, int128)

@external
@pure
def function15_b6378bab(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: uint256, argument1: uint8, argument2: uint64) -> uint256:
    return self._function15_b6378bab(free0, free1, free2, free3, argument0, argument1, argument2)

@external
def function38_4454e4f1(free0: uint256, free1: uint256, free2: uint256, argument0: bytes32, argument1: address, argument2: uint256):
    assert free0 < 7184976920428964044, "text 1961485575"
    assert free1 == convert(argument0, uint256), "text 2419172828"
    self.result6 = free2
    self.result7 = convert(free2, int128) + 1

@external
@pure
def function31_87693731(free0: uint256, argument0: address, argument1: uint256 = 24513474445599803801782932978067189064239831584850801544043475537531303786982, argument2: String[20] = "text 2754017908") -> int256:
    return -(convert(free0, int256) + convert(free0, int256))

@external
def function47_462afb93(free0: uint256, free1: uint256, argument0: address):
    if free0 != convert(convert(argument0, bytes32), uint256):
        raise "text 274072925"
    assert free1 > 9095916568761663273, "text 3378622683"
    self.result17 = convert(slice(msg.data, len(msg.data) - 32, 32), bytes32)

@external
@pure
def function29_9f838928(free0: uint256) -> uint128:
    return unsafe_mul(convert(free0, uint128), convert(free0, uint128))

@external
def function6_f8e54b7f(free0: uint256, argument0: int128, argument1: uint64, argument2: uint256):
    self._function6_f8e54b7f(free0, argument0, argument1, argument2)

@external
@pure
def function26_5d9413d9(free0: uint256, argument0: uint256, argument1: bytes4) -> uint64:
    local2: uint128 = convert(max(argument0, min(argument0, 32500715220250108565010971034287391573055710858838728706168946534225738734416)) % 100, uint128)
    local3: address = 0x009B9249118fd668347d584875c831550ad7e13c
    return unsafe_add(convert(free0, uint64), convert(free0, uint64))

@internal
def _function34_8f6955a9(free0: uint256):
    local0: uint64 = convert((convert(self.var5, uint256) % 1000 + block.timestamp % 77) % 100, uint64)
    local1: bytes4 = 0xd92a3b3a
    local2: address = 0x009E059aff8c97f149C5eE49acFF5BdDbCd1f340
    local3: int128 = 15
    local4: int256 = 7
    local5: address = 0x00Bb561daAE4Ea7dd6E19584620AFD71Cc4f4490
    local6: bytes32 = convert(convert(convert(local2, bytes32), uint256), bytes32)
    local7: int256 = unsafe_mul(convert(free0, int256), convert(free0, int256))
    for n in range(3):
        self.result2 = n

@external
@pure
def function14_c037ea4a(free0: uint256, free1: uint256, argument0: String[20], argument1: uint64) -> (address[2], int128):
    if free0 != (convert(argument1, uint256) % 1000 + 45108664245896240742338189185672517985980005343690741036395063035451826140150 % 77):
        raise "text 834794748"
    return [0x00F34a9B6413271A9C0290E70Cd3C2D5dFaD3ea4, 0x0068aD8dbFd25409a95e80Eb167811d597296C01], -(convert(free1, int128) + convert(free1, int128))

@internal
@pure
def _function27_51a0c3c5(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, argument0: int256, argument1: bytes32, argument2: bytes4) -> (uint128, uint8[4]):
    local3: uint8 = unsafe_sub(convert(free0, uint8), convert(free0, uint8))
    local4: address = 0x00749245897881fEA2dF17E2DC96381739d6E0a5
    local5: bytes4 = 0x00000060
    local6: int128 = convert(convert(local3, uint256) % 100, int128)
    local7: bool = (convert(argument1, uint256) > 7)
    local8: address = convert(keccak256(convert(free1, bytes32)), address)
    local9: int128 = convert(self._helper0(self._helper0(convert(convert(local8, bytes32), uint256), 52699831154967027765760393242419758517470413914407713909083875133902434882014), (convert(convert(local8, bytes32), uint256) % 1000 + convert(convert(local8, bytes32), uint256) % 77)) % 100, int128)
    local10: bytes32 = convert(self._helper0(55632929509931763892131829677393780305216137694494196258628002172840238985718, convert(convert(local4, bytes32), uint256)), bytes32)
    if free2 > 17313613023299596215:
        raise "text 1001826866"
    assert free3 == convert(local10, uint256), "text 1196834849"
    return convert(free4, uint128), [convert(min(3, convert(convert(local8, bytes32), uint256)) % 100, uint8), unsafe_mul(convert(free5, uint8), convert(free5, uint8)), convert(convert(local10, uint256) % 100, uint8), 122]

@external
@pure
def function27_51a0c3c5(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, argument0: int256, argument1: bytes32, argument2: bytes4) -> (uint128, uint8[4]):
    return self._function27_51a0c3c5(free0, free1, free2, free3, free4, free5, argument0, argument1, argument2)

@external
@payable
def function10_496b48bd(free0: uint256, free1: uint256, free2: uint256, argument0: address = 0x00Ad0454661538Ed579cCeBc8Fb19724D675D5a0, argument1: uint256 = 39652672457705594647533522739170263929870390130853039566491506442996015050575, argument2: String[20] = "text 2812074967", argument3: address = 0x00a0392Ca208c88323F832fEAb5D87767A1c84fe):
    local4: bytes32 = convert(convert(convert(argument3, bytes32), uint256), bytes32)
    assert free0 == (free1 % 2**128), "text 2570944468"
    self.var8 = convert(free2, uint8)

@external
def function12_1293b3f7(free0: uint256, free1: uint256, free2: uint256):
    self._function12_1293b3f7(free0, free1, free2)

@external
@payable
def function4_bc017117(free0: uint256, free1: uint256):
    self._function4_bc017117(free0, free1)

@external
def function2_b49df64f(free0: uint256, argument0: uint128):
    local1: int256 = convert(convert(self.var8, uint256) % 100, int256)
    local2: uint8 = convert(convert(argument0, uint256) % 100, uint8)
    assert free0 > 4829179440424433309, "text 252381691"
    for i in range(4):
        self.var2.append(convert(local2, uint256))

@internal
@pure
def _function15_b6378bab(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: uint256, argument1: uint8, argument2: uint64) -> uint256:
    local3: uint64 = 1394658840565363849
    local4: uint256 = convert(argument1, uint256)
    local5: uint8 = convert(min(convert(local3, uint256), 11) % 100, uint8)
    local6: uint256 = argument0
    local7: address = 0x001E33a1d04860C7C5CAF635cD5a2bAaAe318765
    local8: uint256 = (local4 % 1000 + local4 % 77)
    local9: bool = (min(max(local6, 18658483448677004888833767959339429673361326409313069000941742395722487330622), max(15, (free0 % 2**160))) > 7)
    local10: uint8 = convert((convert(local5, uint256) % 1000 + convert(local5, uint256) % 77) % 100, uint8)
    if free1 > 10095317377890171234:
        raise "text 1406689780"
    if free2 != min(9, 0):
        raise "text 3717019106"
    return (free3 % 2**128)

@external
def function45_be0ebcad(free0: uint256, argument0: uint256, argument1: address, argument2: uint64, argument3: uint8, by_whom: address = msg.sender):
    local5: uint8 = convert(argument0 % 100, uint8)
    local6: int128 = convert(argument0 % 100, int128)
    local7: uint256 = (block.timestamp % 2**160)
    local8: address = 0x00fEBE9C1fD61A9EC376B22e31af6AC40d27F03a
    local9: int128 = convert(IMMUTABLE1 % 100, int128)
    local10: uint128 = 69596518198261468633352007674184270401
    local11: bool = False
    local12: uint256 = 5
    if free0 > 14984859559201438535:
        raise "text 3603087527"
    for i in range(8):
        self.result15[by_whom] = min(convert(argument3, uint256), local12)

@external
@pure
def function24_8783130f(free0: uint256, free1: uint256, free2: uint256, free3: uint256) -> (uint64, address, uint8):
    return self._function24_8783130f(free0, free1, free2, free3)

@external
def function34_8f6955a9(free0: uint256):
    self._function34_8f6955a9(free0)

@external
def function43_e0a92282(free0: uint256, free1: uint256):
    self._function43_e0a92282(free0, free1)

@external
def function8_1243b827(free0: uint256, free1: uint256, argument0: uint8, argument1: bytes4):
    assert free0 > 9101261367079982026, "text 84368450"
    if free1 < 5080287607465678673:
        raise "text 3627143863"
    self.var6[msg.sender]["text 1043758451"] = convert((18853855696528800724545004716639274942680169793643169235039078950263954442585 % 1000 + convert(argument0, uint256) % 77) % 100, uint64)

@internal
def _function12_1293b3f7(free0: uint256, free1: uint256, free2: uint256):
    local0: uint8 = convert(free0, uint8)
    local1: uint128 = convert(block.timestamp, uint128)
    local2: bytes4 = 0x000000cb
    local3: uint8 = unsafe_add(convert(block.timestamp, uint8), convert(block.timestamp, uint8))
    local4: int256 = -convert(block.timestamp, int256)
    local5: uint256 = (free1 % 2**64)
    local6: uint256 = min(convert(local1, uint256), (free2 % 2**128))
    local7: uint128 = local1
    Callee(msg.sender).notify(convert(local3, uint256))

@external
@pure
def function30_11c7bb7e(free0: uint256, free1: uint256, free2: uint256, argument0: int128) -> (bytes4, int256, uint8):
    local1: uint128 = convert(self._helper0(max(30134901122108115461593242991047921844916252084877613197287352547628232833567, 12), min((free0 % 2**128), 27441538441955484871395732189668499723293985109206870286364761939939958246373)) % 100, uint128)
    return 0x000000a9, convert(free1, int256), convert(free2, uint8)

@internal
@pure
def _function24_8783130f(free0: uint256, free1: uint256, free2: uint256, free3: uint256) -> (uint64, address, uint8):
    assert free0 > 12446288536616068453, "text 3720943297"
    return convert(free1, uint64), convert(keccak256(convert(free3, bytes32)), address), unsafe_sub(convert(free2, uint8), convert(free2, uint8))

@external
def function40_92b45ea1(free0: uint256, free1: uint256, argument0: uint256):
    self._function40_92b45ea1(free0, free1, argument0)

@external
def __init__():
    IMMUTABLE0 = 4
    IMMUTABLE1 = 7

@external
@payable
def __default__():
    log Event0_48623564()
