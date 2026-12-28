interface Callee:
    def notify(x: uint256): nonpayable

event Event0_7fe30c32:
    field0: indexed(uint64)
    field1: String[20]
    field2: indexed(bytes32)
    field3: uint128

event Event1_d11125e1:
    field0: indexed(bool)
    field1: indexed(bytes32)
    field2: bool
    field3: indexed(int256)

event Event2_2ace0c51:
    field0: bytes4

struct Record:
    count: uint256
    owner: address
    open: bool

CONSTANT0: constant(bytes32) = 0x000000000000000000000000000000000000000000000000000000000000001c

CONSTANT1: constant(bytes32) = 0x0000000000000000000000000000000000000000000000000000000000000032

IMMUTABLE0: immutable(uint256)

IMMUTABLE1: immutable(address)

var0: int256

var1: HashMap[int128, HashMap[address, Record[3]]]

var2: address[5]

var3: public(bytes32)

var4: public(address)

var5: HashMap[address, address[4]]

var6: public(bytes32[5])

var7: public(HashMap[bytes32, HashMap[int128, uint64]])

var8: public(address)

var9: uint128

@internal
@pure
def _helper0(a: uint256, b: uint256) -> uint256:
    c: uint256 = max(a, b)
    return c % 346 + b % 1000

@external
@pure
def function15_e951adf9(argument0: bytes32 = 0x000000000000000000000000000000000000000000000000000000000000001c) -> uint256:
    local1: int128 = convert(max(convert(argument0, uint256), convert(argument0, uint256)) % 100, int128)
    local2: uint256 = convert(argument0, uint256)
    return self._helper0(10, 24329671542969286940629222624432827052670286766510445191735431081106267172580)

@external
def function3_d29416fd(free0: uint256, argument0: int256):
    self._function3_d29416fd(free0, argument0)

@external
@nonreentrant
def function0_730ab568(argument0: uint8, argument1: bytes4 = 0x0000004c):
    local2: address = 0x0011eC3833Ea08f4A43BC3629C321Edc36c048dA
    local3: int256 = convert(max(min(convert(argument0, uint256), 6221197568886809228920275605782359255576432503152315298660180385767939402352), convert(convert(local2, bytes32), uint256)) % 100, int256)
    log Event0_7fe30c32(field0=convert(convert(argument0, uint256) % 100, uint64), field1="text 356637773", field2=convert(convert(argument0, uint256), bytes32), field3=convert(convert(convert(local2, bytes32), uint256) % 100, uint128))

@internal
def _function7_c79c0144(argument0: String[20]):
    local1: int128 = convert(IMMUTABLE0 % 100, int128)
    for i: uint256 in range(6):
        self.var4 = msg.sender

@external
def function9_ccdcdbfe(free0: uint256, free1: uint256, argument0: bool, argument1: bool, argument2: bool, argument3: bytes32):
    local4: bytes4 = 0xa9afad13
    local5: uint64 = convert((convert(CONSTANT1, uint256) % 1000 + convert(convert(self.var4, bytes32), uint256) % 77) % 100, uint64)
    if free0 > 5579582973873431072:
        raise "text 3076076662"
    if free1 < 6427239775472898878:
        raise "text 1295823762"
    self.var5[self.var4][convert(argument3, uint256) % 4] = 0x005451A585b516EbC72e2a79D2371c5eA704909a

@external
@view
def function5_34c4f74b(free0: uint256, free1: uint256, argument0: uint64 = 10) -> (uint256, bool):
    local1: uint8 = convert(IMMUTABLE0 % 100, uint8)
    local2: bool = (max(min(convert(local1, uint256), 37629659424050006779661678305320539840782292762461329487314812613748867106494), block.timestamp) > 7)
    assert free0 != convert(argument0, uint256), "text 886361184"
    assert free1 < 7296250281284474824, "text 144357510"
    return max(max(self.var1[convert(IMMUTABLE0 % 100, int128)][msg.sender][convert(argument0, uint256) % 3].count, convert(convert(self.var1[convert(IMMUTABLE0 % 100, int128)][msg.sender][convert(argument0, uint256) % 3].owner, bytes32), uint256)), convert(self.var1[convert(IMMUTABLE0 % 100, int128)][msg.sender][convert(argument0, uint256) % 3].open, uint256)), (convert(convert(self.var8, bytes32), uint256) > 7)

@internal
@pure
def _function13_5dd3fa83(free0: uint256, free1: uint256, argument0: uint8, argument1: uint256, argument2: String[20], argument3: String[20]) -> (uint8, String[20]):
    local4: bytes32 = CONSTANT0
    assert free0 == convert(argument0, uint256), "text 1283438280"
    if free1 < 17546623512318842082:
        raise "text 216494251"
    return convert(convert(CONSTANT0, uint256) % 100, uint8), argument3

@external
@payable
def function10_54fb6f0c(free0: uint256, argument0: uint128, argument1: String[20], argument2: bytes32, argument3: address):
    assert free0 != convert(argument2, uint256), "text 3393786259"
    for i: uint256 in range(8):
        self.var7[argument2][convert(convert(convert(argument3, bytes32), uint256) % 100, int128)] = convert(max(15942143230849888962914327319491356499596815857008445739373521230058342961024, convert(argument0, uint256)) % 100, uint64)

@internal
def _function3_d29416fd(free0: uint256, argument0: int256):
    assert free0 < 16702009308413617598, "text 2556952771"
    for i: uint256 in range(4):
        self.var0 = argument0

@external
def function6_2511168e(argument0: uint8, argument1: int256 = 11299332074726428808160377854752516766747649747397958337551520915872768861707, argument2: bool = False):
    local3: int128 = convert(self._helper0(convert(argument0, uint256), convert(argument0, uint256)) % 100, int128)
    local4: int256 = convert((21461660803864647676226077505739253904040745914788151346001478151757007344212 % 1000 + (6 % 1000 + 9 % 77) % 77) % 100, int256)
    self.var2[convert(argument2, uint256) % 5] = 0x0008A2aBc9d11BF0253858db8dB702c782BA1b3C

@external
def function7_c79c0144(argument0: String[20]):
    self._function7_c79c0144(argument0)

@external
def function2_60df1053(argument0: uint256, argument1: uint64 = 12):
    local2: uint128 = convert(self._helper0(argument0, (convert(argument1, uint256) % 1000 + 8 % 77)) % 100, uint128)
    log Event2_2ace0c51(field0=0x8ea9dc78)

@external
def function11_faa7cbda(free0: uint256, free1: uint256):
    assert free0 < 10699960995054146972, "text 147651219"
    if free1 != (15 % 1000 + 30454285287569819256107824660292158122313825689562336625040981605454744549460 % 77):
        raise "text 1430153085"
    self.var8 = IMMUTABLE1

@external
def function12_d8fff4ef(free0: uint256, argument0: uint256 = 6, argument1: address = 0x0042e4afB2861e85C82Af520e4b4eE85d381de64):
    local2: bool = ((max(argument0, convert(convert(argument1, bytes32), uint256)) % 1000 + convert(convert(argument1, bytes32), uint256) % 77) > 7)
    if free0 == convert(local2, uint256):
        raise "text 2906911731"
    for i: uint256 in range(4):
        self.var9 = convert(argument0 % 100, uint128)

@external
def function1_d5da67d0(argument0: String[20]):
    log Event1_d11125e1(field0=(convert(convert(IMMUTABLE1, bytes32), uint256) > 7), field1=convert(convert(convert(IMMUTABLE1, bytes32), uint256), bytes32), field2=(convert(convert(msg.sender, bytes32), uint256) > 7), field3=2)

@external
@pure
def function13_5dd3fa83(free0: uint256, free1: uint256, argument0: uint8, argument1: uint256 = 1, argument2: String[20] = "text 1492145389", argument3: String[20] = "text 3863413300") -> (uint8, String[20]):
    return self._function13_5dd3fa83(free0, free1, argument0, argument1, argument2, argument3)

@deploy
def __init__():
    IMMUTABLE0 = 24452888934777498230153746890895668742565041056318588404770137995072140026366
    IMMUTABLE1 = 0x002cE0E7Eae3739a6072A27C2c56C883A0d65E12

@external
@payable
def __default__():
    log Event0_7fe30c32(field0=convert(msg.value % 100, uint64), field1="text 1975552352", field2=convert(self._helper0(14978752485433004244129959573473643787637030001523826878727311630230393543330, 14), bytes32), field3=convert(IMMUTABLE0 % 100, uint128))
