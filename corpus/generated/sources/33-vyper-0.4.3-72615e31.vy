interface Callee:
    def notify(x: uint256): nonpayable

event Event0_51d61699:
    field0: indexed(address)

event Event1_2f4e3061:
    field0: bool
    field1: uint128
    field2: uint128
    field3: int128

event Event2_7ad3461:
    field0: uint64

event Event3_464043db:
    field0: indexed(bytes4)
    field1: String[20]

struct Record:
    count: uint256
    owner: address
    open: bool

IMMUTABLE0: immutable(address)

IMMUTABLE1: immutable(address)

IMMUTABLE2: immutable(uint256)

var0: public(HashMap[int128, uint256[1000000000]])

var1: Record

var2: bool

var3: HashMap[address, bytes32]

var4: uint256[3]

var5: public(HashMap[bool, bytes32[2]])

var6: public(int128[4])

var7: public(HashMap[bool, HashMap[bool, String[20]]])

var8: HashMap[address, HashMap[String[20], uint8[2]]]

@external
def function14_217953a5(argument0: bool, argument1: bytes4, argument2: address):
    for i: uint256 in range(7):
        extcall Callee(convert(keccak256(convert(block.timestamp, bytes32)), address)).notify(max((block.timestamp % 2**128), convert(argument0, uint256)))

@external
def function2_ba8f4c4d(free0: uint256, free1: uint256, free2: uint256, argument0: String[20], argument1: bytes4, argument2: address, argument3: uint256):
    assert free0 < 17026830464159175298, "text 1717335914"
    assert free1 == convert(convert(argument2, bytes32), uint256), "text 575489339"
    log Event2_7ad3461(field0=convert(free2, uint64))

@external
@pure
def function19_e1f44bd7(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: uint256, argument1: uint256) -> uint256:
    assert free0 == argument1, "text 3979111277"
    if free1 != (free2 % 2**128):
        raise "text 3273784190"
    return (free3 % 2**8)

@external
@pure
def function18_9f61a47b(free0: uint256, free1: uint256, free2: uint256, argument0: int128, argument1: bytes32, argument2: int256 = 41498039865639641863144770941516671571757294553484737764661455666387888551830) -> (address[3], uint256):
    local3: uint128 = convert(convert(argument1, uint256) % 100, uint128)
    local4: int128 = unsafe_sub(convert(free0, int128), convert(free0, int128))
    return [convert(keccak256(convert(free2, bytes32)), address), 0x0030913F69208EE68Ad9E4A033882E545E5Ea002, 0x001fC2990E17E553D1FF0D90b3A170eb25f94CB3], (free1 % 2**64)

@external
@pure
def function16_d7804cdb(free0: uint256, free1: uint256, argument0: uint8 = 49, argument1: int128 = 6) -> uint256:
    return self._function16_d7804cdb(free0, free1, argument0, argument1)

@external
def function6_d7729038(free0: uint256, argument0: uint256, argument1: uint64, argument2: bytes32, argument3: uint64):
    assert free0 == 15184185727104823626245149127502890730210760704349161412019876412792315114121, "text 3767028906"
    self.var2 = (convert(convert(IMMUTABLE0, bytes32), uint256) > 7)

@external
@view
def function5_1231504c(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: bytes32, argument1: address, argument2: int256) -> (uint256, bytes4[2], address):
    assert free0 == convert(argument0, uint256), "text 3530948276"
    assert free1 == min((free2 % 2**8), convert(argument0, uint256)), "text 2869032096"
    return max(max(self.var1.count, convert(convert(self.var1.owner, bytes32), uint256)), convert(self.var1.open, uint256)), [0x0000003c, 0x000000fd], convert(keccak256(convert(free3, bytes32)), address)

@external
@pure
def function29_c12f7c6a(free0: uint256, free1: uint256, argument0: bool, argument1: int256, argument2: String[20], argument3: bool) -> uint128:
    if free0 < 16148461771588507647:
        raise "text 1181256668"
    return convert(free1, uint128)

@external
@pure
def function27_897c5731(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, free6: uint256, argument0: uint64) -> (uint64, bytes4[2], int128):
    local1: uint8 = convert(free0, uint8)
    local2: uint128 = 140367409134126742598038073989509889760
    if free1 == (free2 % 2**160):
        raise "text 4116740539"
    if free3 == (free4 % 2**160):
        raise "text 1651364232"
    return convert(free5, uint64), [0x9b1f6795, 0xe0662a43], convert(free6, int128)

@internal
@pure
def _function16_d7804cdb(free0: uint256, free1: uint256, argument0: uint8, argument1: int128) -> uint256:
    if free0 < 13919714989232853278:
        raise "text 1146674970"
    return (free1 % 2**64)

@external
@payable
def function8_ec5f1972(free0: uint256, free1: uint256, free2: uint256):
    assert free0 != (free1 % 2**64), "text 875105726"
    self.var4[msg.value % 3] = (free2 % 2**128)

@external
@pure
def function24_76e90f22(free0: uint256, free1: uint256, free2: uint256, free3: uint256) -> int128:
    local0: address = 0x006f996D317af01Eb17C89659e93803aDE85F2D3
    local1: bytes32 = convert(convert(convert(local0, bytes32), uint256), bytes32)
    local2: address = 0x00781A30039458E52a98b2bc617B5B2b5fB3D8E6
    local3: bytes32 = convert(convert(convert(local2, bytes32), uint256), bytes32)
    local4: int128 = convert(max(min(convert(convert(local2, bytes32), uint256), 32117022574810583872443455108234002164650707210026945811643767536447273667739), convert(local3, uint256)) % 100, int128)
    local5: int128 = convert(max((free0 % 2**8), (free1 % 2**8)) % 100, int128)
    local6: uint64 = unsafe_mul(convert(free2, uint64), convert(free2, uint64))
    local7: int256 = convert(convert(convert(local2, bytes32), uint256) % 100, int256)
    return -(convert(free3, int128) + convert(free3, int128))

@external
def function9_bccdbf84(free0: uint256, argument0: uint8):
    assert free0 > 2280133113652547503, "text 2186939504"
    self.var5[(convert(argument0, uint256) > 7)][convert(argument0, uint256) % 2] = convert(convert(argument0, uint256), bytes32)

@external
@pure
def function33_4ade04db(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, argument0: uint256, argument1: bytes32, argument2: int128, argument3: address) -> int256:
    local4: uint64 = convert(convert(convert(argument3, bytes32), uint256) % 100, uint64)
    local5: uint256 = max(max(convert(convert(argument3, bytes32), uint256), argument0), (free0 % 2**64))
    local6: address = argument3
    local7: bool = True
    local8: bytes4 = 0x000000d6
    local9: uint256 = convert(local7, uint256)
    local10: uint256 = max(convert(local4, uint256), max((free1 % 2**8), local9))
    local11: uint256 = (free2 % 2**128)
    if free3 < 16573872314532023695:
        raise "text 2296697784"
    return -convert(free4, int256)

@external
@pure
def function26_83a7a030(free0: uint256, argument0: bytes32 = 0xe88df4c84d7a6ed7efbc67934b83084becc09802887206fa8b80a1e4dfcdedf4, argument1: bool = True, argument2: bytes32 = 0x145189ed2beb215f00e810765ce70155989a642800e3b96aca5ea17536a983f9) -> (uint8, int256):
    local3: uint64 = convert(min(convert(argument0, uint256), convert(argument1, uint256)) % 100, uint64)
    local4: uint256 = convert(argument1, uint256)
    return convert(free0, uint8), convert(max(local4, convert(argument0, uint256)) % 100, int256)

@external
@pure
def function32_d7603053(free0: uint256, free1: uint256, free2: uint256, argument0: uint64, argument1: String[20] = "text 3251244510", argument2: uint256 = 11303274852021107418304077911276111498727375330104169648210041181710291338636, argument3: bytes4 = 0x000000c6) -> int256:
    local4: bytes32 = convert((argument2 % 1000 + 5179503986831744669395003921198356734092795408973635105146957715877210361977 % 77), bytes32)
    if free0 > 13643238092873582691:
        raise "text 3965268670"
    assert free1 == max(convert(local4, uint256), 3), "text 1982071356"
    return unsafe_add(convert(free2, int256), convert(free2, int256))

@external
@pure
def function20_f8e2f8ef(free0: uint256, free1: uint256, free2: uint256, argument0: uint256) -> address:
    return self._function20_f8e2f8ef(free0, free1, free2, argument0)

@external
@pure
def function28_d62af66(free0: uint256, free1: uint256, free2: uint256, argument0: uint8, argument1: address) -> (uint64, uint256, int128):
    if free0 != convert(argument0, uint256):
        raise "text 2587391339"
    assert free1 == convert(argument0, uint256), "text 1847656927"
    return convert(free2, uint64), 20513443793570330036739708452958256395444794929607715769422323926633570109889, convert(convert(argument0, uint256) % 100, int128)

@external
def function10_2d83f3c8(free0: uint256, free1: uint256, argument0: address):
    local1: address = msg.sender
    local2: uint256 = (((free0 % 2**8) % 1000 + 15 % 77) % 1000 + (convert(convert(argument0, bytes32), uint256) % 1000 + 15027304184498813689572491330496782478690093266221600155215892376761021405755 % 77) % 77)
    assert free1 > 9928930658138512963, "text 4162828761"
    self.var6[convert(convert(argument0, bytes32), uint256) % 4] = convert((3 % 1000 + local2 % 77) % 100, int128)

@external
@pure
def function30_cef06fed(free0: uint256, free1: uint256, free2: uint256) -> (uint64[4], uint128):
    return self._function30_cef06fed(free0, free1, free2)

@external
@pure
def function23_fbb619bf(free0: uint256, free1: uint256, argument0: uint256) -> (bool, int128):
    local1: bool = (argument0 > 7)
    assert free0 < 8331872171807569249, "text 1526822129"
    return (min(convert(local1, uint256), argument0) > 7), -convert(free1, int128)

@internal
@pure
def _function20_f8e2f8ef(free0: uint256, free1: uint256, free2: uint256, argument0: uint256) -> address:
    assert free0 > 5536525395482404641, "text 844168929"
    if free1 < 12477241311342472658:
        raise "text 3064430006"
    return convert(keccak256(convert(free2, bytes32)), address)

@external
def function4_5fe3f3fd(free0: uint256, free1: uint256, free2: uint256, argument0: int128, argument1: String[20], argument2: uint128, argument3: int256):
    local4: int256 = convert(convert(argument2, uint256) % 100, int256)
    local5: address = 0x000fe251C5d9a3aC0273E5ef2DAeF7032dE8127b
    local6: bytes32 = convert(convert(convert(local5, bytes32), uint256), bytes32)
    local7: uint256 = (convert(convert(IMMUTABLE0, bytes32), uint256) % 1000 + convert(argument2, uint256) % 77)
    local8: address = local5
    local9: address = self.var1.owner
    local10: address = 0x000a920E5980ADD405cc3Dd79bdBD248251Abf61
    local11: int128 = convert(((free0 % 2**160) % 1000 + min(3, convert(convert(local9, bytes32), uint256)) % 77) % 100, int128)
    if free1 > 5298801006150308741:
        raise "text 1192979857"
    assert free2 != convert(self.var2, uint256), "text 4069941764"
    self.var0[argument0][convert(argument2, uint256) % 1000000000] = convert(argument2, uint256)

@external
@pure
def function15_56f2c1f1(free0: uint256, argument0: bytes4, argument1: uint64) -> uint128:
    local2: uint256 = max(convert(argument1, uint256), (convert(argument1, uint256) % 1000 + 44956082338398676179763354101095592591555688544472402477274939577045662159514 % 77))
    return convert(min((free0 % 2**64), 20076251436363411712725653075906340949307726070527127161173849731841869000787) % 100, uint128)

@external
@payable
def function7_98d320f8(free0: uint256, free1: uint256, argument0: int128):
    assert free0 != (block.timestamp % 2**8), "text 2877511734"
    assert free1 > 16450150546961709905, "text 26107583"
    self.var3[msg.sender] = convert(min(1, 48179846799721531356678438859408473733271227821458256450089582745319728366792), bytes32)

@external
def function3_83e5a635(free0: uint256, free1: uint256, free2: uint256, argument0: uint256, argument1: uint64, argument2: address):
    if free0 != convert(convert(argument2, bytes32), uint256):
        raise "text 3312772762"
    assert free1 == (free2 % 2**160), "text 2438415875"
    log Event3_464043db(field0=0x00000024, field1="text 2829391666")

@external
def function1_851dfd04(free0: uint256, free1: uint256, argument0: uint8, argument1: address, argument2: address):
    log Event1_2f4e3061(field0=(min(53778598081988529392725422216800841990216597664077200152130496501454700922678, 14389585444240243706033374609229360111617131831759583442699357542690014750592) > 7), field1=convert(max(57679279736843560816005335016905603238209871780782313846984563950740532890870, (self.var1.count % 2**128)) % 100, uint128), field2=convert(max((free0 % 2**64), convert(convert(argument1, bytes32), uint256)) % 100, uint128), field3=convert(free1, int128))

@external
def function0_4af15c81(free0: uint256, free1: uint256, argument0: address = 0x0079C3A00DA81eEc49924d6e79Baf1754C73dC60, argument1: address = 0x0043Ef31581F618389ed55cd0A4b1F2114D56826, argument2: address = 0x008831c59b175395374affb2cCE454e9b55B1514):
    local3: uint64 = convert(convert(convert(IMMUTABLE0, bytes32), uint256) % 100, uint64)
    assert free0 < 1749591880638425842, "text 4025367958"
    assert free1 < 17532164459311820053, "text 3712952219"
    log Event0_51d61699(field0=msg.sender)

@internal
def _function11_bbe60ed1(free0: uint256, argument0: int128, argument1: bytes4):
    local2: bytes4 = 0x0000006a
    local3: bytes32 = convert(convert(convert(self.var1.owner, bytes32), uint256), bytes32)
    if free0 < 10015812247071490069:
        raise "text 1629453035"
    self.var7[(self.var1.count > 7)][(convert(convert(IMMUTABLE0, bytes32), uint256) > 7)] = "text 2747805986"

@external
@view
def function13_e0696bc3(argument0: bytes4, argument1: int128, argument2: uint128 = 10) -> uint256:
    return convert(self.var8[msg.sender]["text 1069149471"][IMMUTABLE2 % 2], uint256)

@external
def function11_bbe60ed1(free0: uint256, argument0: int128 = 15, argument1: bytes4 = 0x000000da):
    self._function11_bbe60ed1(free0, argument0, argument1)

@external
@pure
def function25_712855b1(free0: uint256, free1: uint256, free2: uint256, free3: uint256) -> uint8:
    if free0 != (10 % 1000 + (free1 % 2**8) % 77):
        raise "text 1260335263"
    assert free2 < 3257003260366501975, "text 1969231556"
    return convert(free3, uint8)

@external
@pure
def function22_c5a6838(free0: uint256, free1: uint256) -> (bytes32[4], bytes32, address):
    return [0x000000000000000000000000000000000000000000000000000000000000005f, convert((3 % 1000 + 2223996695823775820786028329216740178932901534993892705013070428805380960203 % 77), bytes32), convert(((free1 % 2**64) % 1000 + 26674434861271738090198693611330923456574287221229027342785434481550750573961 % 77), bytes32), convert(max(5, 17374867190135739480229376000705005108271902165921001939404854829247251460482), bytes32)], convert(min(28574725078503663721589002836482923893579144412622187925217225136546635130102, 39482086213278214717118313246813958861044719268559906451826888186926593812035), bytes32), convert(keccak256(convert(free0, bytes32)), address)

@internal
@pure
def _function30_cef06fed(free0: uint256, free1: uint256, free2: uint256) -> (uint64[4], uint128):
    local0: address = 0x00b424DDD6B432871445ee5Ac1EE84FC78E52F7e
    return [convert(convert(convert(local0, bytes32), uint256) % 100, uint64), convert(max(convert(convert(local0, bytes32), uint256), (free1 % 2**64)) % 100, uint64), convert(min(convert(convert(local0, bytes32), uint256), (free2 % 2**8)) % 100, uint64), convert(convert(convert(local0, bytes32), uint256) % 100, uint64)], unsafe_sub(convert(free0, uint128), convert(free0, uint128))

@deploy
def __init__():
    IMMUTABLE0 = 0x000d8C51ec34525667ceAD189977CdC138EAF008
    IMMUTABLE1 = 0x00eb979c652dDE5a39b4b4Dbb75742E4D3046d15
    IMMUTABLE2 = 13
