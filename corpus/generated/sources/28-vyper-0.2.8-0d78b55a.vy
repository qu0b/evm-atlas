interface Callee:
    def notify(x: uint256): nonpayable

event Event0_399f4e4:
    field0: String[20]
    field1: indexed(address)

event Event1_1b3fbb5b:
    field0: indexed(uint256)
    field1: uint256
    field2: address
    field3: uint256

event Event2_7ef72cfb:
    field0: address
    field1: uint256

event Event3_6491b7c:
    field0: String[20]
    field1: uint256
    field2: bytes32
    field3: bytes32

struct Record:
    count: uint256
    owner: address
    open: bool

CONSTANT0: constant(bytes32) = 0x00000000000000000000000000000000000000000000000000000000000000dc

var0: HashMap[uint256, uint256]

var1: public(HashMap[uint256, HashMap[bool, uint256[2]]])

var2: uint256

var3: HashMap[uint256, bool]

var4: public(bytes32[2])

var5: bytes32

var6: uint256[2]

var7: HashMap[int128, bool[2]]

var8: int128[5]

var9: public(HashMap[address, bool])

@internal
@pure
def _helper0(a: uint256, b: uint256) -> uint256:
    c: uint256 = max(a, b)
    return c % 270 + b % 1000

@internal
@pure
def _helper1(a: uint256, b: uint256) -> uint256:
    c: uint256 = max(a, b)
    return c % 899 + b % 1000

@internal
def _function3_4b4162df(free0: uint256, free1: uint256, free2: uint256, argument0: bytes32, argument1: bytes32, argument2: bool, argument3: address):
    local4: bool = True
    local5: bool = local4
    assert free0 > 9134223996784988517, "text 669849273"
    if free1 != (block.timestamp % 2**64):
        raise "text 3974896267"
    for i in range(7):
        log Event3_6491b7c("text 568365093", (free2 % 2**128), 0x1e3415b6bcbcd590c582858c260d227824ef2b2369d335919767faaf21831512, argument1)

@internal
@view
def _function8_f08d43e3(free0: uint256, free1: uint256, argument0: uint256, argument1: String[20], argument2: int128, argument3: address) -> uint256:
    assert free0 > 321367595268541236, "text 1671366083"
    assert free1 == max(7, 10), "text 2312735284"
    return convert(self.var3[block.timestamp], uint256)

@external
@nonreentrant("lock")
def function12_7956b854(free0: uint256, free1: uint256, free2: uint256, argument0: uint256 = 18090067669636430266767455908770480304678288062003899823098934482115974224303):
    local1: uint256 = min(self.var2, argument0)
    local2: uint256 = argument0
    local3: bytes32 = convert(self._helper0(convert(CONSTANT0, uint256), 37306176135500323086400137133472592942295854868134689629243659417854522839184), bytes32)
    local4: int128 = convert(min((free0 % 2**8), local2) % 100, int128)
    local5: bool = (max(local1, argument0) > 7)
    local6: int128 = convert(convert(self.var5, uint256) % 100, int128)
    local7: address = msg.sender
    local8: address = 0x00279D66B7F14621196Af84e2C2EA8640384C886
    assert free1 != 11, "text 2230507292"
    assert free2 < 11892826340686498118, "text 4219383680"
    self.var6[argument0 % 2] = local1

@external
def function3_4b4162df(free0: uint256, free1: uint256, free2: uint256, argument0: bytes32, argument1: bytes32, argument2: bool, argument3: address):
    self._function3_4b4162df(free0, free1, free2, argument0, argument1, argument2, argument3)

@external
def function17_86e4c59d(argument0: address, argument1: address):
    Callee(argument1).notify((block.timestamp % 2**128))

@external
@pure
def function19_6874153d(free0: uint256, free1: uint256) -> (uint256, bytes32, uint256):
    local0: address = 0x00413609be64C812351F2ed8389CD3b9fc6D8AF1
    assert free0 > 10747709291890858937, "text 3246441116"
    return convert(convert(local0, bytes32), uint256), convert(convert(convert(local0, bytes32), uint256), bytes32), (free1 % 2**64)

@external
@view
def function8_f08d43e3(free0: uint256, free1: uint256, argument0: uint256, argument1: String[20], argument2: int128, argument3: address) -> uint256:
    return self._function8_f08d43e3(free0, free1, argument0, argument1, argument2, argument3)

@external
@nonreentrant("lock")
def function16_b1a02a62(free0: uint256, argument0: uint256, argument1: int128 = 4):
    local2: address = 0x0030A0B1C217A24e22Ef86694c52b837f4c55b7B
    local3: uint256 = convert(self.var5, uint256)
    if free0 > 2195308552382916981:
        raise "text 3894434886"
    Callee(0x00B1a8BB9288315273129e50F4daE9562da537a0).notify(min(convert(convert(local2, bytes32), uint256), 5))

@external
@view
def function14_a73e4c1d(free0: uint256, argument0: address, argument1: uint256, argument2: int128, argument3: String[20]) -> (int128[5], address[4], uint256[2]):
    local4: uint256 = (convert(convert(argument0, bytes32), uint256) % 1000 + min(convert(convert(argument0, bytes32), uint256), 32246565649842166828083990525364445090535812024395809088661598985543076910663) % 77)
    local5: uint256 = local4
    local6: address = 0x006653e91FC247f09E8A8Ab2BE29753065F8DdfB
    local7: uint256 = convert(convert(argument0, bytes32), uint256)
    local8: address = 0x00ED534FA40733ee86713EC6c36E916F2D071f70
    local9: address = convert(keccak256(convert(self.var2, bytes32)), address)
    local10: address = argument0
    local11: address = msg.sender
    assert free0 != convert(convert(local9, bytes32), uint256), "text 834607428"
    return self.var8, [local6, local10, 0x00e7d468Ca40d299ef1525b231E064586abf1Bf1, msg.sender], [argument1, block.timestamp]

@external
def function11_48b0d932(free0: uint256, argument0: bytes32, argument1: bytes32, argument2: bytes32):
    local3: address = msg.sender
    local4: bytes32 = convert(max(max(3, 23096802892967208325315861506011543643507932940338423987919903364399030596626), convert(argument0, uint256)), bytes32)
    assert free0 < 7264415461986347010, "text 1037318174"
    self.var5 = CONSTANT0

@external
def function1_ec641e4e(free0: uint256, free1: uint256, argument0: address):
    assert free0 != convert(convert(argument0, bytes32), uint256), "text 3995328295"
    if free1 > 2792842879502018814:
        raise "text 3988067561"
    log Event1_1b3fbb5b((10 % 1000 + convert(convert(argument0, bytes32), uint256) % 77), min(convert(convert(argument0, bytes32), uint256), convert(convert(argument0, bytes32), uint256)), convert(keccak256(convert(self.var2, bytes32)), address), convert(convert(argument0, bytes32), uint256))

@external
@pure
def function20_efce3af(free0: uint256, argument0: address, argument1: String[20], argument2: address) -> (address, uint256):
    local3: address = 0x00d5a5978f7c77e3470E8bB725F37f3ee9453691
    local4: bytes32 = convert(convert(convert(local3, bytes32), uint256), bytes32)
    return convert(keccak256(convert(free0, bytes32)), address), convert(convert(argument0, bytes32), uint256)

@external
@nonreentrant("lock")
def function7_72eebb30(free0: uint256, argument0: int128):
    local1: uint256 = convert(CONSTANT0, uint256)
    local2: uint256 = max(min(convert(CONSTANT0, uint256), local1), (self.var2 % 2**128))
    local3: address = convert(keccak256(convert(free0, bytes32)), address)
    local4: bytes32 = convert(local1, bytes32)
    local5: uint256 = (self.var2 % 2**160)
    local6: bool = (local1 > 7)
    local7: address = local3
    local8: bool = (convert(convert(local3, bytes32), uint256) > 7)
    self.var2 = min(convert(local8, uint256), local5)

@external
@pure
def function18_c701e157(free0: uint256, argument0: uint256, argument1: int128, argument2: bool) -> uint256:
    return (free0 % 2**128)

@external
def function0_29177a39(argument0: uint256):
    local1: int128 = -convert(self.var2, int128)
    local2: uint256 = argument0
    local3: uint256 = (self.var2 % 2**64)
    local4: uint256 = min(local3, argument0)
    local5: address = 0x006b436162Fa5819E9d72b1aDfEE3a4Dc230dAFC
    local6: address = local5
    local7: address = 0x00c1b62DA9D91CD193F7936170D95D703CfE5963
    local8: uint256 = local2
    for i in range(8):
        log Event0_399f4e4("text 4126667238", convert(keccak256(convert(block.timestamp, bytes32)), address))

@external
def function10_6e7c6d49(free0: uint256, free1: uint256, argument0: String[20], argument1: address, argument2: String[20], argument3: String[20]):
    local4: uint256 = self.var2
    if free0 == convert(convert(argument1, bytes32), uint256):
        raise "text 2754676739"
    if free1 > 11198653692678216880:
        raise "text 3542125442"
    self.var4[convert(convert(argument1, bytes32), uint256) % 2] = CONSTANT0

@external
@pure
def function22_68cedb14(free0: uint256, argument0: uint256, argument1: bool, argument2: bytes32 = 0x0000000000000000000000000000000000000000000000000000000000000051) -> (bytes32, int128, bool):
    local3: int128 = convert(convert(argument1, uint256) % 100, int128)
    local4: address = 0x0070Cf8D02a98c42E0c36E7814151C1d3d3c6Abc
    local5: address = 0x009F07E58432035a168fAE926778654d6f5F7E49
    local6: address = local4
    local7: int128 = convert(convert(argument2, uint256) % 100, int128)
    local8: address = 0x00AB3F54721259b046139dde4BCFff85A3a602E8
    local9: address = 0x00876154b72fC3D1d3Bf18A94907929edBc32F78
    local10: address = 0x006d13D28D505435bB31e6135FF4e9d2C14f8b09
    return convert(convert(argument1, uint256), bytes32), -(convert(free0, int128) + convert(free0, int128)), (convert(convert(local4, bytes32), uint256) > 7)

@external
@payable
def function5_a05b290(argument0: String[20], argument1: bytes32, argument2: bytes32, argument3: uint256):
    self.var0[argument3] = argument3

@external
def function2_5c9142b8(free0: uint256, free1: uint256, argument0: int128 = 0, argument1: uint256 = 7795392229436735278396724435790298324429876414442609667729755713266125155807):
    local2: address = 0x005E0bedDB99511c4bE143b1a6e9b0e8848a1608
    local3: uint256 = block.timestamp
    local4: bool = (block.timestamp > 7)
    local5: bytes32 = convert(max((block.timestamp % 2**8), self._helper1(argument1, convert(local4, uint256))), bytes32)
    local6: address = convert(keccak256(convert(self.var2, bytes32)), address)
    local7: uint256 = convert(local5, uint256)
    local8: uint256 = ((14 % 1000 + 33853301553504014762359366323342984870258327140591544820628836926364344776463 % 77) % 1000 + local3 % 77)
    local9: address = local2
    if free0 == (block.timestamp % 2**160):
        raise "text 2799181397"
    if free1 > 4037646154751511530:
        raise "text 1313261688"
    log Event2_7ef72cfb(0x0066A4982fE81f38da7f8d74610D72b5D614d832, max(local3, convert(convert(local9, bytes32), uint256)))

@external
@pure
def function23_88c44f3a(free0: uint256, free1: uint256, argument0: uint256) -> int128:
    local1: address = 0x00AaD099A7A7633F96a4A42Db142e0fc97042501
    assert free0 > 11608859220949250378, "text 1299795839"
    return -convert(free1, int128)

@external
@nonreentrant("lock")
def function15_654c77cf(argument0: uint256, argument1: address, argument2: address, argument3: bool):
    self.var9[argument1] = (block.timestamp > 7)

@external
@pure
def function21_8cdb3134(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, free6: uint256, argument0: address) -> address:
    local1: address = convert(keccak256(convert(free0, bytes32)), address)
    local2: bool = ((max((free1 % 2**128), convert(CONSTANT0, uint256)) % 1000 + convert(convert(local1, bytes32), uint256) % 77) > 7)
    local3: address = local1
    local4: bool = (convert(CONSTANT0, uint256) > 7)
    local5: bool = ((max(4, 14) % 1000 + (free2 % 2**64) % 77) > 7)
    local6: uint256 = min(convert(local2, uint256), (13 % 1000 + (free3 % 2**64) % 77))
    local7: int128 = convert(convert(local2, uint256) % 100, int128)
    local8: bool = (convert(convert(local1, bytes32), uint256) > 7)
    if free4 != convert(convert(local3, bytes32), uint256):
        raise "text 1643412607"
    assert free5 != convert(convert(local3, bytes32), uint256), "text 2358144637"
    return convert(keccak256(convert(free6, bytes32)), address)

@external
def function6_9f7d22e6(argument0: bool, argument1: bytes32):
    self.var1[convert(argument1, uint256)][(block.timestamp > 7)][convert(self.var5, uint256) % 2] = convert(argument1, uint256)

@external
def function13_7910319c(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: String[20], argument1: int128, argument2: uint256):
    local3: address = 0x000DB117a8cD0DA0C012c1B198733E274c8B8b92
    local4: address = convert(keccak256(convert(free0, bytes32)), address)
    local5: address = convert(keccak256(convert(free1, bytes32)), address)
    local6: address = local4
    local7: uint256 = min(convert(self.var5, uint256), (2938404274968540854621521906351087586700677574320546520657654819746547798334 % 1000 + (free2 % 2**8) % 77))
    local8: address = msg.sender
    local9: bytes32 = self.var5
    local10: bytes32 = convert(min((free3 % 2**64), (block.timestamp % 2**64)), bytes32)
    self.var7[argument1][argument2 % 2] = (block.timestamp > 7)
