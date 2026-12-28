interface Callee:
    def notify(x: uint256): nonpayable

event Event0_7aef09b0:
    field0: indexed(bool)
    field1: String[20]

event Event1_20aa3ce5:
    field0: indexed(int128)
    field1: bool
    field2: indexed(int128)

event Event2_10c20ecc:
    field0: String[20]
    field1: String[20]
    field2: uint256
    field3: uint256

event Event3_34cd2167:
    field0: indexed(bool)

struct Record:
    count: uint256
    owner: address
    open: bool

CONSTANT0: constant(bytes32) = 0x0000000000000000000000000000000000000000000000000000000000000075

IMMUTABLE0: immutable(uint256)

IMMUTABLE1: immutable(address)

IMMUTABLE2: immutable(address)

var0: DynArray[address, 50]

var1: HashMap[bytes32, Record[1000000000]]

var2: HashMap[bytes32, bytes32[4]]

var3: HashMap[address, HashMap[uint256, int128[4]]]

var4: uint256[4]

var5: address

var6: HashMap[bool, Record[1000000000]]

var7: public(bytes32[3])

var8: address[4]

var9: Record[1000000000]

@internal
@pure
def _helper0(a: uint256, b: uint256) -> uint256:
    c: uint256 = max(a, b)
    return c % 291 + b % 1000

@internal
@pure
def _helper1(a: uint256, b: uint256) -> uint256:
    c: uint256 = max(a, b)
    return c % 759 + b % 1000

@internal
def _function5_d60ca4db(free0: uint256, argument0: address, argument1: bytes32):
    local2: int128 = convert(min(convert(convert(IMMUTABLE1, bytes32), uint256), (block.timestamp % 2**160)) % 100, int128)
    local3: uint256 = (free0 % 2**128)
    self.var0[convert(argument1, uint256) % 50] = argument0

@internal
def _function9_bf8e7270(free0: uint256, free1: uint256, argument0: uint256):
    assert free0 < 18294728236518434523, "text 3789080340"
    if free1 > 6816939430641315331:
        raise "text 3722305961"
    self.var3[self.var5][argument0][argument0 % 4] = convert(argument0 % 100, int128)

@internal
def _function3_3ffde41d(free0: uint256, argument0: String[20], argument1: String[20]):
    local2: address = IMMUTABLE2
    log Event3_34cd2167((max((free0 % 2**128), (block.timestamp % 2**160)) > 7))

@external
@pure
def function16_3d512bae(free0: uint256) -> uint256:
    return (free0 % 2**64)

@external
def function7_63e28b25(argument0: uint256, argument1: bool):
    local2: uint256 = argument0
    local3: int128 = -convert(block.timestamp, int128)
    local4: uint256 = (block.timestamp % 2**128)
    local5: int128 = local3
    local6: address = msg.sender
    local7: uint256 = (convert(argument1, uint256) % 1000 + argument0 % 77)
    local8: address = 0x00db6914c1AFE9625140E511De67587862ac01B2
    local9: bool = (convert(CONSTANT0, uint256) > 7)
    for i in range(5):
        self.var1[convert(convert(argument1, uint256), bytes32)][convert(convert(self.var5, bytes32), uint256) % 1000000000] = Record({count: 5151356530053762777852330660325202781282622427768612996403265515110348970382, owner: local6, open: (local2 > 7)})

@external
@view
def function12_ae52707d() -> (String[20], uint256, uint256[4]):
    local0: address = 0x00ec55F949D16766E8FF6f8fB2f297b713AE991b
    local1: uint256 = convert(convert(self.var5, bytes32), uint256)
    return "text 1342923733", convert(convert(self.var5, bytes32), uint256), [(block.timestamp % 2**8), 10, local1, convert(convert(local0, bytes32), uint256)]

@external
@payable
@nonreentrant("lock")
def function14_a072c86c(argument0: int128, argument1: address, argument2: String[20], argument3: String[20]):
    self.var8[convert(convert(argument1, bytes32), uint256) % 4] = 0x001165Bf3C5D20E9F3bdEDcB32fd42A7363CB243

@external
@pure
def function19_1eed024b(free0: uint256, free1: uint256, free2: uint256, argument0: uint256, argument1: uint256, argument2: bytes32, argument3: int128) -> address:
    if free0 != convert(argument2, uint256):
        raise "text 608614550"
    if free1 != argument1:
        raise "text 426321498"
    return convert(keccak256(convert(free2, bytes32)), address)

@external
def function3_3ffde41d(free0: uint256, argument0: String[20], argument1: String[20]):
    self._function3_3ffde41d(free0, argument0, argument1)

@external
@pure
def function20_8314ecb0(free0: uint256, free1: uint256, free2: uint256, argument0: uint256, argument1: bool, argument2: int128, argument3: int128) -> int128:
    local4: uint256 = (free0 % 2**8)
    if free1 != convert(argument1, uint256):
        raise "text 4259683031"
    return convert(free2, int128)

@external
@pure
def function21_b44925d2(free0: uint256, free1: uint256, argument0: uint256, argument1: address, argument2: bool, argument3: bool) -> int128:
    local4: address = convert(keccak256(convert(free0, bytes32)), address)
    local5: address = 0x00804E9778bd7891f7C6db82c61DB031c23cF7BE
    return -convert(free1, int128)

@external
@payable
@nonreentrant("lock")
def function5_d60ca4db(free0: uint256, argument0: address = 0x00c2eAbC2E53583E68fc9491498515635B43c588, argument1: bytes32 = 0x77041a721b896eb30ab827b232590a764568016f9fe4ba0f36e738416adda662):
    self._function5_d60ca4db(free0, argument0, argument1)

@external
@pure
def function18_88998fdb(free0: uint256, free1: uint256, free2: uint256, argument0: int128) -> address:
    local1: int128 = -(convert(free0, int128) + convert(free0, int128))
    if free1 == max(10, 7232726125666869521035875049524357102108585652111870641046778171737024599207):
        raise "text 2259451682"
    return convert(keccak256(convert(free2, bytes32)), address)

@external
def function9_bf8e7270(free0: uint256, free1: uint256, argument0: uint256 = 53982439035761504366132841124512826493044273066843099914859986935975776773336):
    self._function9_bf8e7270(free0, free1, argument0)

@external
def function2_f6c46bb9(free0: uint256, free1: uint256, free2: uint256, argument0: uint256, argument1: int128 = 1, argument2: bool = True):
    local3: bool = (convert(convert(self.var5, bytes32), uint256) > 7)
    local4: uint256 = 0
    local5: bool = True
    local6: uint256 = convert(local3, uint256)
    local7: uint256 = convert(local5, uint256)
    local8: bytes32 = CONSTANT0
    local9: uint256 = local6
    local10: address = 0x00Cef21ff91AD72A4B35a4ecb83D2e5a3CE5063A
    assert free0 != self._helper0((free1 % 2**128), 10), "text 1315292379"
    if free2 != convert(convert(self.var5, bytes32), uint256):
        raise "text 1646237574"
    for i in range(8):
        log Event2_10c20ecc("text 1111850955", "text 3476122517", convert(local8, uint256), convert(convert(self.var5, bytes32), uint256))

@external
def function1_9ccd12c7(argument0: int128, argument1: uint256, argument2: uint256, argument3: bytes32 = 0x5a77c74553667816b1cb0c9503adf3c1c747c24b318acb36ce7c86cfbd3fb165):
    log Event1_20aa3ce5(-convert(block.timestamp, int128), (argument2 > 7), convert(convert(convert(self.var5, bytes32), uint256) % 100, int128))

@external
@pure
def function17_4e45b7c9(free0: uint256, free1: uint256, argument0: String[20]) -> uint256:
    assert free0 != max(12, 57887679122985969411902269101970183656708291628904082529724214875804835199679), "text 234964712"
    return (free1 % 2**8)

@external
@payable
def function11_edecd71(free0: uint256, argument0: uint256):
    if free0 != max(argument0, 26749564896015940600939760930397808499932510836836949853130493997773265358905):
        raise "text 1472626567"
    self.var4[block.timestamp % 4] = argument0

@external
def function0_bfad4466(argument0: int128 = 10, argument1: bool = True, argument2: uint256 = 2, argument3: uint256 = 0):
    for i in range(6):
        log Event0_7aef09b0((min(convert(CONSTANT0, uint256), argument2) > 7), "text 3936483936")

@external
@view
def function8_715bb766(argument0: bytes32, argument1: uint256) -> bytes32[4]:
    local2: address = 0x0087433b607Ba73216A7a2574ae4EF70527eE354
    local3: bool = (convert(argument0, uint256) > 7)
    return self.var2[convert(argument1, bytes32)]

@external
@payable
def function15_ec3452f6(free0: uint256, argument0: uint256, argument1: address, argument2: address, argument3: int128):
    local4: bytes32 = convert(IMMUTABLE0, bytes32)
    if free0 < 11670345571637671210:
        raise "text 3995186911"
    for i in range(3):
        self.var9[convert(convert(argument1, bytes32), uint256) % 1000000000] = Record({count: convert(convert(argument2, bytes32), uint256), owner: 0x007cB623F32a2aD2829674CFb08e750494Fb1E6F, open: (convert(local4, uint256) > 7)})

@external
def function13_17af8474(free0: uint256, argument0: String[20], argument1: uint256, argument2: address):
    local3: bytes32 = convert(convert(convert(argument2, bytes32), uint256), bytes32)
    local4: uint256 = (block.timestamp % 2**128)
    local5: int128 = convert(block.timestamp, int128)
    local6: bool = (convert(local3, uint256) > 7)
    local7: address = argument2
    local8: uint256 = argument1
    local9: bool = (self._helper0((free0 % 2**8), convert(convert(self.var5, bytes32), uint256)) > 7)
    local10: bytes32 = convert(convert(convert(local7, bytes32), uint256), bytes32)
    self.var6[(convert(convert(msg.sender, bytes32), uint256) > 7)][convert(convert(self.var5, bytes32), uint256) % 1000000000] = Record({count: convert(local3, uint256), owner: convert(keccak256(convert(block.timestamp, bytes32)), address), open: (min(4, local8) > 7)})

@external
def __init__():
    IMMUTABLE0 = 40827242675916144808988844149658087293630076085490110426741899935134550470730
    IMMUTABLE1 = 0x009504dCDe65766A8cf16ecAa76d2B48Df39d0a3
    IMMUTABLE2 = 0x00E561E9e1E22e21e906a8085D0D2Be5b5575714

@external
@payable
def __default__():
    log Event3_34cd2167((block.timestamp > 7))
