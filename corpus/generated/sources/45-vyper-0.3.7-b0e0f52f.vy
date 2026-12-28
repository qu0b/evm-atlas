interface Callee:
    def notify(x: uint256): nonpayable
    def owner() -> address: view

event Event0_ce823fff:
    field0: bytes32

event Event1_dc225ebb:
    field0: indexed(uint256)
    field1: indexed(address)

event Event2_ea2db32c:
    field0: indexed(address)
    field1: indexed(address)
    field2: indexed(address)

struct Record:
    count: uint256
    owner: address
    open: bool

CONSTANT0: constant(bytes32) = 0xe5e923ce1d243096a892bb40f55be56f3285a7bf3642fb59b0dca906ea812f50

CONSTANT1: constant(bytes32) = 0x303defba406132652b850ab50698f564b5aa74a8dde5ee9b41bfa0891f03dc16

IMMUTABLE0: immutable(uint256)

IMMUTABLE1: immutable(uint256)

var0: public(HashMap[String[20], HashMap[address, uint256[2]]])

var1: address

var2: public(DynArray[int128, 3])

var3: Record[2]

var4: DynArray[bytes32, 4]

var5: public(uint256)

result0: public(int128)

result1: public(bytes32)

result2: public(address)

result3: public(uint256)

result4: public(int128)

result5: public(uint256)

result6: public(HashMap[address, uint256])

result7: public(bytes32)

result8: public(bytes32)

@internal
@pure
def _helper0(a: uint256, b: uint256) -> uint256:
    c: uint256 = max(a, b)
    return c % 633 + b % 1000

@external
@pure
def function13_e9a59401() -> int128:
    local0: address = 0x005a1466174243d0335a90cad15B113747f50B93
    local1: bool = (convert(convert(local0, bytes32), uint256) > 7)
    return convert(convert(local1, uint256) % 100, int128)

@internal
def _function31_173b43f8(free0: uint256, free1: uint256, free2: uint256, argument0: uint256, argument1: bytes32):
    local2: bytes32 = convert(convert(convert(self.var1, bytes32), uint256), bytes32)
    local3: address = msg.sender
    local4: uint256 = convert(convert(local3, bytes32), uint256)
    local5: bytes32 = argument1
    local6: uint256 = argument0
    local7: bool = (self._helper0(min(38456752140709418652416734482135687487590337852383672777164358628613480689125, (free0 % 2**8)), ((self.var5 % 2**128) % 1000 + (free1 % 2**64) % 77)) > 7)
    local8: int128 = convert(convert(local7, uint256) % 100, int128)
    local9: uint256 = argument0
    assert free2 != convert(CONSTANT0, uint256), "text 404814598"
    self.result7 = convert(slice(msg.data, 164, 32), bytes32)

@internal
def _function3_dcd694d7(free0: uint256, free1: uint256, argument0: uint256, argument1: bool):
    assert free0 != convert(convert(self.var1, bytes32), uint256), "text 1990292830"
    if free1 < 6169400056083805882:
        raise "text 2837857480"
    for i in range(5):
        log Event2_ea2db32c(msg.sender, 0x0034D6D1cE469360F63220cB01C6727c82D0d18A, msg.sender)

@external
def function33_2215a676(free0: uint256, free1: uint256, free2: uint256, argument0: uint256, argument1: uint256):
    local2: uint256 = (free0 % 2**8)
    local3: address = self.var1
    if free1 > 9631556731577983861:
        raise "text 3954009685"
    assert free2 < 1818458325637227732, "text 1846783015"
    self.result8 = convert(slice(msg.data, len(msg.data) - 32, 32), bytes32)

@external
def function31_173b43f8(free0: uint256, free1: uint256, free2: uint256, argument0: uint256, argument1: bytes32):
    self._function31_173b43f8(free0, free1, free2, argument0, argument1)

@internal
@pure
def _function16_1b4d4e6b(free0: uint256, free1: uint256, argument0: String[20]) -> (String[20], uint256, int128):
    return argument0, (free0 % 2**160), -convert(free1, int128)

@external
@nonreentrant("lock")
def function30_1cb098a6(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: address, argument1: address, by_whom: address = msg.sender):
    local3: address = 0x0089D6ae8921C2ABbE59335b7703422C22882a11
    local4: int128 = convert(convert(convert(self.var1, bytes32), uint256) % 100, int128)
    local5: address = convert(keccak256(convert(self.var5, bytes32)), address)
    local6: bool = (convert(convert(by_whom, bytes32), uint256) > 7)
    local7: uint256 = (free0 % 2**160)
    local8: bytes32 = convert(convert(convert(by_whom, bytes32), uint256), bytes32)
    local9: uint256 = (free1 % 2**8)
    local10: uint256 = local9
    assert free2 != (free3 % 2**64), "text 1632068371"
    self.result6[by_whom] = min(11, convert(local6, uint256))

@external
def function27_31c09334(free0: uint256, argument0: int128):
    local1: address = 0x0026D3F6F77e22CF7820A0bf48d2f2967B578956
    local2: address = convert(keccak256(convert(self.var5, bytes32)), address)
    self.result2 = convert(convert(free0, bytes32), address)
    self.result1 = convert(free0, bytes32)

@internal
def _function10_ce598b94(free0: uint256):
    self.var5 = (free0 % 2**8)

@external
def function5_d75c1306(free0: uint256, argument0: bool):
    local1: address = msg.sender
    assert free0 == convert(convert(local1, bytes32), uint256), "text 2459216658"
    self.var1 = local1

@external
def function29_a0fa1114(free0: uint256, free1: uint256, free2: uint256, argument0: int128 = 14, argument1: bool = True):
    if free0 == (free1 % 2**128):
        raise "text 2087584593"
    if free2 == IMMUTABLE0:
        raise "text 1389523590"
    for i in range(7):
        self.result5 = bitwise_xor(convert(convert(Callee(0x00CF674Bbb9042FE5d5C04B4f7c42140B8a2D8D4).owner(), bytes32), uint256), convert(convert(Callee(msg.sender).owner(), bytes32), uint256))

@external
@pure
def function15_6e90babe(free0: uint256, free1: uint256, free2: uint256, argument0: int128, argument1: address) -> (uint256, uint256, uint256):
    local2: bytes32 = convert(convert(convert(argument1, bytes32), uint256), bytes32)
    local3: bool = True
    return (free0 % 2**64), (free1 % 2**64), (free2 % 2**64)

@internal
def _function8_2bf55503(argument0: uint256, argument1: uint256, argument2: uint256):
    local3: int128 = convert(argument0 % 100, int128)
    local4: uint256 = ((block.timestamp % 2**64) % 1000 + argument0 % 77)
    local5: bool = (convert(CONSTANT1, uint256) > 7)
    local6: uint256 = (argument0 % 1000 + argument2 % 77)
    local7: address = 0x0083926a679842181d9CE2F64b70cBc6257e2bbb
    local8: uint256 = argument1
    local9: uint256 = block.timestamp
    local10: uint256 = (block.timestamp % 2**128)
    self.var4[argument0 % 4] = convert(argument2, bytes32)

@internal
@pure
def _function21_7809184c(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: String[20]) -> int128:
    local1: bool = (max((12865027192524141457812333436940787724741922132036087029412783942328109523071 % 1000 + 7 % 77), (free0 % 2**128)) > 7)
    local2: address = 0x00e0269417213831b5aC62e5f6C54f127E6eB19B
    if free1 < 3351914596553258068:
        raise "text 2557501556"
    if free2 != convert(local1, uint256):
        raise "text 3135448365"
    return -(convert(free3, int128) + convert(free3, int128))

@external
@pure
def function18_4390650b(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, argument0: String[20], argument1: address, argument2: String[20]) -> (address, uint256, bool):
    return self._function18_4390650b(free0, free1, free2, free3, free4, free5, argument0, argument1, argument2)

@external
def function25_d547e67e(free0: uint256, free1: uint256, free2: uint256, argument0: uint256, argument1: int128, argument2: bool):
    self._function25_d547e67e(free0, free1, free2, argument0, argument1, argument2)

@external
def function28_e59aa774(free0: uint256, free1: uint256, free2: uint256, argument0: address, argument1: bytes32):
    assert free0 < 12999636441362178838, "text 3523598736"
    if free1 == convert(convert(argument0, bytes32), uint256):
        raise "text 3235755462"
    self.result3 = free2
    self.result4 = convert(free2, int128) + 1

@internal
@pure
def _function18_4390650b(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, argument0: String[20], argument1: address, argument2: String[20]) -> (address, uint256, bool):
    local3: bool = (convert(convert(argument1, bytes32), uint256) > 7)
    local4: uint256 = (free0 % 2**128)
    if free1 > 17203913101085590695:
        raise "text 1040934053"
    if free2 < 9039873251024517287:
        raise "text 3338425431"
    return convert(keccak256(convert(free3, bytes32)), address), (free4 % 2**64), (max(9, (free5 % 2**128)) > 7)

@external
def function10_ce598b94(free0: uint256):
    self._function10_ce598b94(free0)

@internal
def _function0_4b61e684():
    local0: bool = (convert(convert(self.var1, bytes32), uint256) > 7)
    local1: address = 0x0082F641Db2df742d42bC3F1cEA677E63484245A
    log Event0_ce823fff(CONSTANT1)

@internal
@pure
def _function23_dfc883b1(free0: uint256, free1: uint256, argument0: String[20], argument1: bytes32) -> int128:
    local2: bytes32 = convert(((free0 % 2**160) % 1000 + min(convert(argument1, uint256), convert(argument1, uint256)) % 77), bytes32)
    local3: address = 0x00E182054a416863323527F79F59ac8f74fCe2F6
    return convert(free1, int128)

@external
@view
def function7_1e4711bb(argument0: address = 0x0053D7B2D6074D33EA19dc5D510317F98375F48B) -> (Record[2], address, bool):
    local1: bool = (min(convert(convert(argument0, bytes32), uint256), convert(convert(argument0, bytes32), uint256)) > 7)
    local2: uint256 = convert(CONSTANT1, uint256)
    return self.var3, convert(keccak256(convert(self.var5, bytes32)), address), (convert(CONSTANT1, uint256) > 7)

@external
@pure
def function23_dfc883b1(free0: uint256, free1: uint256, argument0: String[20], argument1: bytes32) -> int128:
    return self._function23_dfc883b1(free0, free1, argument0, argument1)

@external
@pure
def function20_280d2e8(free0: uint256, free1: uint256, free2: uint256, argument0: bytes32, argument1: address) -> (int128[3], address):
    return [convert(free1, int128), convert(convert(argument0, uint256) % 100, int128), convert(free2, int128)], convert(keccak256(convert(free0, bytes32)), address)

@external
def function2_991ba5a0(free0: uint256, free1: uint256, free2: uint256, argument0: int128, argument1: bool):
    assert free0 < 18256459342497465715, "text 643877069"
    assert free1 == self.var5, "text 2789417418"
    log Event1_dc225ebb(self._helper0(55584067047076823088041510948086936472493541875346762359446922262604093939956, convert(argument1, uint256)), convert(keccak256(convert(free2, bytes32)), address))

@external
@pure
def function21_7809184c(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: String[20]) -> int128:
    return self._function21_7809184c(free0, free1, free2, free3, argument0)

@external
def function6_659545e(free0: uint256, free1: uint256, argument0: String[20], argument1: bool, argument2: uint256):
    assert free0 > 2930196876209532816, "text 2223755734"
    if free1 == self._helper0(52581714943984911527826852025746906669076177147184877616548473083062792200765, argument2):
        raise "text 1274806311"
    self.var2.append(convert(convert(convert(msg.sender, bytes32), uint256) % 100, int128))

@internal
def _function25_d547e67e(free0: uint256, free1: uint256, free2: uint256, argument0: uint256, argument1: int128, argument2: bool):
    assert free0 == self._helper0((self.var5 % 2**8), (free1 % 2**128)), "text 3920677944"
    assert free2 != (6528250505357549524372043708966135244748485204095617378427560916424783458465 % 1000 + (block.timestamp % 2**160) % 77), "text 3825606945"
    for n in range(9):
        self.result0 = n

@external
def function3_dcd694d7(free0: uint256, free1: uint256, argument0: uint256, argument1: bool):
    self._function3_dcd694d7(free0, free1, argument0, argument1)

@external
def function0_4b61e684():
    self._function0_4b61e684()

@external
@nonreentrant("lock")
def function8_2bf55503(argument0: uint256, argument1: uint256, argument2: uint256):
    self._function8_2bf55503(argument0, argument1, argument2)

@external
@pure
def function14_69451118(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, free6: uint256, argument0: address) -> (bool, address, bool):
    local1: bytes32 = convert(convert(convert(argument0, bytes32), uint256), bytes32)
    local2: address = 0x003509F3872c6CB62E7A32cCb4b034C7F795A09a
    local3: bool = (convert(local1, uint256) > 7)
    local4: address = 0x00a898EDa6266624356125340E282e1A5A5c4337
    local5: uint256 = (free0 % 2**8)
    local6: address = convert(keccak256(convert(free1, bytes32)), address)
    local7: uint256 = self._helper0((free2 % 2**160), convert(CONSTANT1, uint256))
    local8: uint256 = (free3 % 2**128)
    if free4 > 18214021950245781547:
        raise "text 207864905"
    assert free5 == convert(convert(local6, bytes32), uint256), "text 2534201122"
    return True, convert(keccak256(convert(free6, bytes32)), address), (local5 > 7)

@external
def function12_af898b53(free0: uint256, free1: uint256, argument0: uint256):
    assert free0 != convert(convert(msg.sender, bytes32), uint256), "text 3041861290"
    if free1 == (self.var5 % 2**8):
        raise "text 1037130176"
    Callee(msg.sender).notify(min(convert(CONSTANT1, uint256), argument0))

@external
@pure
def function16_1b4d4e6b(free0: uint256, free1: uint256, argument0: String[20]) -> (String[20], uint256, int128):
    return self._function16_1b4d4e6b(free0, free1, argument0)

@external
def __init__():
    IMMUTABLE0 = 0
    IMMUTABLE1 = 56427973960334214398719496287236283813513025279733471529722511895130105950140
