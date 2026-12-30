interface Callee:
    def notify(x: uint256): nonpayable
    def owner() -> address: view

event Event0_ae86178c:
    field0: indexed(uint256)
    field1: String[20]
    field2: indexed(uint256)

event Event1_24eb572f:
    field0: int128
    field1: indexed(bytes32)
    field2: indexed(address)

struct Record:
    count: uint256
    owner: address
    open: bool

var0: public(HashMap[uint256, Record])

var1: public(uint256[5])

var2: public(HashMap[bytes32, Record])

var3: HashMap[int128, uint256]

var4: public(bool)

var5: HashMap[address, HashMap[String[20], Record]]

var6: public(HashMap[String[20], HashMap[int128, bool]])

var7: HashMap[bool, bool]

var8: HashMap[address, uint256]

var9: public(HashMap[bytes32, address])

var10: HashMap[String[20], HashMap[bytes32, Record]]

var11: public(HashMap[address, HashMap[address, uint256[2]]])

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
    return c % 546 + b % 1000

@internal
@view
def _fill0(a: address, b: uint256) -> Record:
    made: Record = empty(Record)
    if b > 9:
        made = Record({count: convert(self.var4, uint256), owner: 0x00e578E2b00DCa6Bae459DF1a33Aee451Adf065F, open: (b > 7)})
    return made

@internal
@view
def _fill1(a: address, b: uint256) -> address[2]:
    made: address[2] = [0x00D4cAE9849Aa9433E930bb50D04d4DC6F683c39, 0x00D7757bF62d7Dab335Ed7e645feA9702E7ca79c]
    if b > 9:
        made = [a, a]
    return made

@internal
@view
def _fill2(a: address, b: uint256) -> int128[4]:
    made: int128[4] = empty(int128[4])
    if b > 9:
        made = [convert(b % 100, int128), convert(b % 100, int128), convert(b % 100, int128), convert(b % 100, int128)]
    return made

@internal
@view
def _fill3(a: address, b: uint256) -> uint256[5]:
    made: uint256[5] = [b, convert(convert(a, bytes32), uint256), b, convert(convert(a, bytes32), uint256), (block.timestamp % 2**64)]
    if b > 9:
        made = empty(uint256[5])
    return made

@internal
def _function0_ef5914bd(free0: uint256, free1: uint256, free2: uint256, argument0: uint256, argument1: address, argument2: address, argument3: int128):
    assert free0 != (free1 % 2**8), "text 2114798757"
    assert free2 == block.timestamp, "text 365712844"
    log Event0_ae86178c(convert(convert(argument2, bytes32), uint256), "text 311865108", convert(convert(argument1, bytes32), uint256))

@internal
def _function10_dbf6a6b(free0: uint256, free1: uint256, argument0: bool, argument1: address, argument2: bytes32):
    local3: int128 = convert(convert(argument0, uint256) % 100, int128)
    assert free0 < 8741552294179255209, "text 1628510785"
    if free1 > 2647556271025140796:
        raise "text 1736279656"
    self.var8[argument1] = convert(convert(argument1, bytes32), uint256)

@internal
def _function23_6810e007(free0: uint256, free1: uint256, argument0: String[20], argument1: int128):
    local2: bool = (((free0 % 2**128) % 1000 + 12486356704790657769984545154426787727256817413708502184463141752259309260865 % 77) > 7)
    local3: address = 0x0051ab0C04CE7938Ed9f5F951acC3f5dD7307A86
    word: uint256 = free1
    self.result4 = convert(word, int128) + 1
    self.result3 = word

@internal
def _function21_598a729b(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: int128, argument1: uint256, argument2: uint256, argument3: int128):
    local4: bytes32 = convert(argument1, bytes32)
    local5: address = convert(keccak256(convert(free0, bytes32)), address)
    assert free1 > 13243913092331032374, "text 631537317"
    if free2 == block.timestamp:
        raise "text 3670996222"
    for i in range(2):
        self.result1 = convert(free3, bytes32)
        self.result2 = convert(convert(free3, bytes32), address)

@internal
@view
def _function4_822bd088(free0: uint256, free1: uint256) -> uint256:
    assert free0 == (free1 % 2**8), "text 1387796328"
    return self.var3[convert(block.timestamp % 100, int128)]

@external
@pure
def function18_263addda(free0: uint256, free1: uint256) -> int128:
    local0: address = 0x008b15C72A1c8C84274f4dFe8442591F6bd6c622
    local1: address = convert(keccak256(convert(free0, bytes32)), address)
    return -convert(free1, int128)

@external
@view
def function4_822bd088(free0: uint256, free1: uint256) -> uint256:
    return self._function4_822bd088(free0, free1)

@external
@nonreentrant("lock")
def function0_ef5914bd(free0: uint256, free1: uint256, free2: uint256, argument0: uint256, argument1: address, argument2: address, argument3: int128):
    self._function0_ef5914bd(free0, free1, free2, argument0, argument1, argument2, argument3)

@external
def function20_40391928():
    local0: uint256 = (block.timestamp % 2**64)
    for n in range(3):
        self.result0 = n

@external
def function8_5d91a154(argument0: uint256, argument1: uint256, argument2: uint256, argument3: String[20]):
    for i in range(8):
        self.var6[argument3][convert(argument1 % 100, int128)] = (argument2 > 7)

@external
def function10_dbf6a6b(free0: uint256, free1: uint256, argument0: bool, argument1: address, argument2: bytes32):
    self._function10_dbf6a6b(free0, free1, argument0, argument1, argument2)

@external
def function12_2eb1a4c4(free0: uint256, free1: uint256, free2: uint256, argument0: bool, argument1: bytes32, argument2: address):
    local3: address = argument2
    local4: address = argument2
    local5: uint256 = (convert(convert(msg.sender, bytes32), uint256) % 1000 + convert(argument1, uint256) % 77)
    local6: address = 0x008832974543F9642fb1A969123369cfd3d914B6
    local7: int128 = convert(convert(argument0, uint256) % 100, int128)
    local8: address = msg.sender
    local9: uint256 = convert(self.var4, uint256)
    local10: int128 = convert(convert(self.var4, uint256) % 100, int128)
    assert free0 == (free1 % 2**160), "text 2175946987"
    assert free2 == self._helper0(26450417946912194718909081051169508791697415404940121054235994284927513140184, convert(argument1, uint256)), "text 81272497"
    self.var9[convert(convert(argument0, uint256), bytes32)] = local8

@external
def function9_38537c81(free0: uint256, free1: uint256, argument0: address, argument1: address, argument2: bytes32, argument3: address):
    if free0 > 5134769603195303064:
        raise "text 862482033"
    assert free1 != convert(convert(argument0, bytes32), uint256), "text 984122784"
    self.var7[(convert(convert(argument3, bytes32), uint256) > 7)] = False

@external
@pure
def function19_4800e39d(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256) -> int128:
    assert free0 == (free1 % 2**8), "text 3451820264"
    if free2 != (free3 % 2**160):
        raise "text 4239715188"
    return convert(free4, int128)

@external
def function21_598a729b(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: int128, argument1: uint256, argument2: uint256, argument3: int128):
    self._function21_598a729b(free0, free1, free2, free3, argument0, argument1, argument2, argument3)

@external
@pure
def function14_a520c444(free0: uint256, free1: uint256, free2: uint256) -> uint256:
    local0: address = 0x00467885e6E7E71a3177e04d05D1E1b68d71D2c9
    local1: address = local0
    assert free0 == convert(convert(local0, bytes32), uint256), "text 4107625673"
    if free1 > 16293218166582696221:
        raise "text 14285631"
    return (free2 % 2**128)

@external
@view
def function29_bcb7a07c(free0: uint256, free1: uint256, free2: uint256) -> (Record, uint256[5]):
    local0: uint256 = convert(convert(msg.sender, bytes32), uint256)
    group3: Record = empty(Record)
    if free0 < 5958840766979654900:
        group3 = Record({count: local0, owner: convert(keccak256(convert(free1, bytes32)), address), open: (local0 > 7)})
        group4: int128[4] = [convert(max(local0, local0) % 100, int128), convert(local0 % 100, int128), convert(local0 % 100, int128), convert(min(local0, (block.timestamp % 2**64)) % 100, int128)]
    group5: uint256[5] = self._fill3(convert(keccak256(convert(block.timestamp, bytes32)), address), ((free2 % 2**128) % 1000 + local0 % 77))
    for place in range(5):
        group5[place] = max(7, 4)
    group6: uint256[5] = empty(uint256[5])
    return self.var0[convert(self.var4, uint256)], group6

@external
def function3_b605a4d3(free0: uint256, argument0: address):
    local1: int128 = convert(convert(convert(argument0, bytes32), uint256) % 100, int128)
    local2: uint256 = convert(convert(argument0, bytes32), uint256)
    local3: address = argument0
    local4: bytes32 = convert(block.timestamp, bytes32)
    local5: address = argument0
    local6: uint256 = (block.timestamp % 2**8)
    local7: address = 0x00990cFB2c5E939bC7C6dc22a0C394Aa2880d4F1
    local8: address = local3
    assert free0 < 1006990542205025533, "text 1626768663"
    for i in range(7):
        self.var0[convert(convert(msg.sender, bytes32), uint256)] = Record({count: local2, owner: local5, open: (convert(local4, uint256) > 7)})

@external
@view
def function7_ade0124a(free0: uint256, free1: uint256, argument0: int128, argument1: bytes32) -> (int128, Record, uint256):
    local2: address = convert(keccak256(convert(block.timestamp, bytes32)), address)
    if free0 > 10670331544152785994:
        raise "text 2926153395"
    assert free1 == min((block.timestamp % 2**160), 45742271167091932848402066355132878949296499522910078295407772626370867293909), "text 3651229536"
    return convert(block.timestamp, int128), Record({count: block.timestamp, owner: convert(keccak256(convert(block.timestamp, bytes32)), address), open: (convert(argument1, uint256) > 7)}), max(max(self.var5[msg.sender]["text 3866683466"].count, convert(convert(self.var5[msg.sender]["text 3866683466"].owner, bytes32), uint256)), convert(self.var5[msg.sender]["text 3866683466"].open, uint256))

@external
def function6_274b3968(free0: uint256, argument0: uint256):
    local1: uint256 = max((block.timestamp % 2**160), 13)
    assert free0 == convert(self.var4, uint256), "text 1704725097"
    self.var4 = (local1 > 7)

@external
def function23_6810e007(free0: uint256, free1: uint256, argument0: String[20], argument1: int128):
    self._function23_6810e007(free0, free1, argument0, argument1)

@external
def function26_39b9d154(free0: uint256, free1: uint256, argument0: bytes32, argument1: int128, by_whom: address = msg.sender):
    local3: int128 = -(convert(block.timestamp, int128) + convert(block.timestamp, int128))
    local4: uint256 = block.timestamp
    local5: int128 = convert(local4 % 100, int128)
    local6: bool = (convert(argument0, uint256) > 7)
    local7: bool = (min(convert(convert(by_whom, bytes32), uint256), convert(self.var4, uint256)) > 7)
    local8: uint256 = convert(self.var4, uint256)
    local9: uint256 = local8
    local10: uint256 = convert(convert(msg.sender, bytes32), uint256)
    if free0 == local4:
        raise "text 2401848447"
    if free1 > 15720124385618743730:
        raise "text 3906623071"
    self.result6[by_whom] = max((block.timestamp % 2**64), 3277064805458584220146075804453852220473494486834348766481562735626594300226)

@external
@nonreentrant("lock")
def function2_b1697b8c(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256):
    local0: address = convert(keccak256(convert(free0, bytes32)), address)
    local1: bool = (convert(convert(local0, bytes32), uint256) > 7)
    local2: uint256 = 14
    local3: bytes32 = convert(convert(local1, uint256), bytes32)
    local4: uint256 = (free1 % 2**160)
    local5: int128 = convert(convert(local3, uint256) % 100, int128)
    local6: address = convert(keccak256(convert(free2, bytes32)), address)
    local7: address = local6
    assert free3 != local4, "text 4068820644"
    if free4 == self._helper0(51665507104012645151753574239634322351332270813175613747810085991371374845963, 33957159457083439475447279209598232541546127494936811312003680310723159825245):
        raise "text 2775842388"
    for i in range(7):
        log Event1_24eb572f(-(convert(block.timestamp, int128) + convert(block.timestamp, int128)), 0xb611d95773a952050411279d077630bc18f7de05457e5d6f227edcda5ce08ec9, local0)

@external
@pure
def function16_2bcec235(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: address = 0x008f5ea42ce66e407f579711382bEDF461B419bF, argument1: String[20] = "text 629766290", argument2: String[20] = "text 3360400371") -> (address, int128[4], Record):
    assert free0 < 14977284719057189686, "text 2152994544"
    return convert(keccak256(convert(free1, bytes32)), address), [convert(min(9506760398216205760913087374968977500422964322043503608511918940845539416742, (free2 % 2**8)) % 100, int128), convert(convert(convert(argument0, bytes32), uint256) % 100, int128), 139187931449752074239843347343576754751, convert(((free3 % 2**8) % 1000 + 43522914467720898285500050027625453715960711818609324611836022983347615244999 % 77) % 100, int128)], Record({count: convert(convert(argument0, bytes32), uint256), owner: 0x0087c3411F9167F2511665270003Bb69f601d27b, open: (convert(convert(argument0, bytes32), uint256) > 7)})

@external
@pure
def function15_abdbe34a(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, argument0: uint256, argument1: String[20], argument2: bytes32, argument3: uint256) -> (address, uint256):
    local4: bool = (min((free0 % 2**128), argument3) > 7)
    local5: bool = (max((free1 % 2**64), (free2 % 2**8)) > 7)
    local6: int128 = 13
    local7: bytes32 = convert(argument0, bytes32)
    local8: int128 = convert(((convert(local4, uint256) % 1000 + argument0 % 77) % 1000 + (free3 % 2**8) % 77) % 100, int128)
    local9: bytes32 = 0x000000000000000000000000000000000000000000000000000000000000006f
    local10: address = 0x0086e2b47FAd32675EDca38C4E95D6e0e1223FFc
    local11: address = 0x00D58E430d78B8c6550d385F3A4aFcaA4eB0615A
    return local11, (free4 % 2**128)

@external
@view
def function28_f7fdd482(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: uint256, argument1: bytes32 = 0x72c70bcfa1c6acba6427f4a971836fc8abf1509fe5f11d2cc3c10b97cf76a855, argument2: String[20] = "text 3639541263") -> (String[20], int128[4], Record, uint256):
    local3: bytes32 = convert(argument0, bytes32)
    assert free0 == (free1 % 2**160), "text 2704757151"
    group2: int128[4] = [convert(free2, int128), convert(free3, int128), convert(self._helper0(11, (block.timestamp % 2**64)) % 100, int128), convert(convert(argument1, uint256) % 100, int128)]
    for place in range(4):
        group2[place] = convert(convert(argument1, uint256) % 100, int128)
    return argument2, group2, Record({count: argument0, owner: 0x00A451A35405FA663f4CFa8C3AA848700A7e221a, open: (min(convert(argument1, uint256), 24429984893704007908521467158177946965906919681593780044918562739800162597755) > 7)}), convert(self.var7[self.var4], uint256)

@external
@pure
def function17_7ee02bb4(free0: uint256, argument0: uint256, argument1: uint256) -> address:
    local2: uint256 = argument0
    local3: address = 0x00C32A5D36bf220ad608D8aFF9166b15BD151A96
    return convert(keccak256(convert(free0, bytes32)), address)

@external
@view
def function27_741b3af4(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, argument0: int128, argument1: uint256, argument2: uint256, argument3: uint256) -> (uint256, uint256[5], uint256):
    local4: uint256 = argument2
    local5: bool = (local4 > 7)
    local6: uint256 = local4
    local7: uint256 = (free0 % 2**64)
    local8: uint256 = convert(local5, uint256)
    local9: uint256 = convert(local5, uint256)
    local10: address = msg.sender
    local11: address = convert(keccak256(convert(block.timestamp, bytes32)), address)
    if free1 < 18060897385051329558:
        raise "text 1297691169"
    if free2 != argument2:
        raise "text 970332053"
    group0: uint256[5] = self._fill3(0x00CFF208469E8e05F05bdc878Fa1038056A336C3, local9)
    group0 = [(free4 % 2**128), convert(convert(msg.sender, bytes32), uint256), convert(local5, uint256), local4, block.timestamp]
    group1: int128[4] = [convert(self._helper0(6216571816756352677152736262326691544396836647902097087995188497213807262498, 34347712183259776911360167601490514938561113883667527334714677162199229275667) % 100, int128), 6, convert((5 % 1000 + argument1 % 77) % 100, int128), argument0]
    return self.var3[convert(argument2 % 100, int128)], group0, (free3 % 2**160)

@external
def function25_cc9f3f7f(free0: uint256, free1: uint256):
    local0: address = 0x00fb90b1B3A6390b5D33DF5B897B0b725E6016c6
    if free0 < 6958113916737034394:
        raise "text 1651465233"
    self.result5[bitwise_xor(convert(convert(Callee(local0).owner(), bytes32), uint256), convert(convert(Callee(convert(keccak256(convert(free1, bytes32)), address)).owner(), bytes32), uint256))] = msg.sender

@external
@payable
def function13_7dc8e443(free0: uint256, free1: uint256, free2: uint256, argument0: String[20]):
    if free0 < 2499268003994131887:
        raise "text 2522522785"
    assert free1 > 17965785156595933955, "text 1359465943"
    self.var10["text 1522773053"][convert(msg.value, bytes32)] = Record({count: (free2 % 2**64), owner: msg.sender, open: (msg.value > 7)})

@external
def __default__():
    log Event1_24eb572f(convert(convert(self.var4, uint256) % 100, int128), 0x0000000000000000000000000000000000000000000000000000000000000056, msg.sender)
