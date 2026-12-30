interface Callee:
    def notify(x: uint256): nonpayable
    def owner() -> address: view

event Event0_1b56d75b:
    field0: address
    field1: bool
    field2: int128
    field3: indexed(uint256)

event Event1_b5e4eb97:
    pass

struct Record:
    count: uint256
    owner: address
    open: bool

CONSTANT0: constant(bytes32) = 0x9111302d140fd1b40fc71a80946a244f538cea098cf9cb428141915ef793ccac

CONSTANT1: constant(bytes32) = 0x63c08362ff87554ff8b0e539adca3409903a599c8e66ae3a1f478f64d280f8a1

var0: String[40]

var1: HashMap[bytes32, uint256[1000000000]]

var2: bool

result0: public(int128)

result1: public(bytes32)

result2: public(address)

result3: public(uint256)

result4: public(int128)

result5: public(uint256)

result6: public(HashMap[address, uint256])

@internal
@view
def _fill0(a: address, b: uint256) -> Record:
    made: Record = Record({count: block.timestamp, owner: 0x00fEF063c4B4a6A638075E16614565431bc8bA33, open: (b > 7)})
    if b > 9:
        made = empty(Record)
    return made

@internal
@view
def _fill1(a: address, b: uint256) -> bool[5]:
    made: bool[5] = [(convert(convert(a, bytes32), uint256) > 7), (convert(CONSTANT0, uint256) > 7), self.var2, (len(self.var0) > 7), (len(self.var0) > 7)]
    if b > 9:
        made = [(b > 7), (block.timestamp > 7), (convert(convert(a, bytes32), uint256) > 7), (b > 7), True]
    return made

@internal
@view
def _fill2(a: address, b: uint256) -> bytes32[3]:
    made: bytes32[3] = [0x000000000000000000000000000000000000000000000000000000000000000e, convert(b, bytes32), convert(min(8, convert(convert(a, bytes32), uint256)), bytes32)]
    if b > 9:
        made = [convert(min(4, (len(self.var0) % 2**8)), bytes32), convert(b, bytes32), convert(convert(convert(a, bytes32), uint256), bytes32)]
    return made

@internal
@view
def _fill3(a: address, b: uint256) -> uint256[4]:
    made: uint256[4] = [convert(CONSTANT0, uint256), convert(convert(a, bytes32), uint256), min(b, b), max(2, 43226488807911286844804495762733164682954787852601181852643245360490984122597)]
    if b > 9:
        made = empty(uint256[4])
    return made

@internal
def _function1_cc1c993b(free0: uint256, free1: uint256, free2: uint256, argument0: uint256, argument1: int128):
    local2: address = 0x0074606E7db819D5be3D0b3f2aFe9b36038B3029
    local3: address = 0x00987B124867fB97135d34AdA036317E4bFD8666
    local4: bool = (argument0 > 7)
    local5: uint256 = ((convert(CONSTANT1, uint256) % 1000 + 8 % 77) % 1000 + (block.timestamp % 2**8) % 77)
    local6: uint256 = (free0 % 2**8)
    local7: int128 = convert(((free1 % 2**160) % 1000 + convert(convert(local2, bytes32), uint256) % 77) % 100, int128)
    local8: int128 = convert(convert(convert(local2, bytes32), uint256) % 100, int128)
    local9: uint256 = (len(self.var0) % 2**128)
    if free2 != min(local6, 7497388466096529032753055909046312579804881494058323427682093916695928258983):
        raise "text 3751635989"
    log Event1_b5e4eb97()

@internal
def _function5_ecee80eb(free0: uint256, argument0: bytes32, argument1: String[20], argument2: String[20]):
    local3: uint256 = convert(argument0, uint256)
    local4: bool = (convert(argument0, uint256) > 7)
    self.var2 = (max(14, (free0 % 2**160)) > 7)

@internal
def _function19_89a4e4a1(argument0: address, argument1: String[20], argument2: int128, by_whom: address):
    self.result6[by_whom] = convert(convert(argument0, bytes32), uint256)

@internal
@view
def _function22_5480c5b9(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, argument0: int128, argument1: uint256, argument2: bytes32, argument3: bytes32) -> (uint256, Record):
    local4: uint256 = argument1
    assert free0 == 2462621166097380777050405350367382530186561605237517662127851943481273193174, "text 3909669374"
    group3: bytes32[3] = [convert(max(local4, (len(self.var0) % 2**160)), bytes32), 0x000000000000000000000000000000000000000000000000000000000000002d, convert(local4, bytes32)]
    group4: Record = self._fill0(0x0093f561da17a70f44091EDbbb29De5Afa948576, (convert(argument3, uint256) % 1000 + 5 % 77))
    if free1 != (free2 % 2**8):
        group4.open = self.var2
        group4 = Record({count: (free3 % 2**64), owner: 0x005AC8f1c4347DF834ed82Abaa6A4a1165a41B34, open: (((free4 % 2**160) % 1000 + 36051014984887108970931344323040408359296979703763101955646164174987192838988 % 77) > 7)})
        group4.count = (free5 % 2**8)
        group5: bytes32[3] = [convert((local4 % 1000 + convert(argument2, uint256) % 77), bytes32), convert(min(convert(argument2, uint256), 6), bytes32), convert(local4, bytes32)]
    return len(self.var0), group4

@internal
def _function15_eab80713(free0: uint256, free1: uint256, free2: uint256, argument0: bytes32, argument1: uint256, argument2: address):
    local3: uint256 = min(convert(argument0, uint256), argument1)
    local4: int128 = convert(convert(convert(argument2, bytes32), uint256) % 100, int128)
    local5: address = convert(keccak256(convert(len(self.var0), bytes32)), address)
    local6: bool = (local3 > 7)
    local7: address = argument2
    local8: uint256 = max(max(convert(local6, uint256), convert(local6, uint256)), (block.timestamp % 2**8))
    local9: int128 = convert(local3 % 100, int128)
    local10: bool = (max(convert(self.var2, uint256), min(convert(CONSTANT1, uint256), (free0 % 2**160))) > 7)
    if free1 == len(self.var0):
        raise "text 4090439341"
    self.result2 = convert(convert(free2, bytes32), address)
    self.result1 = convert(free2, bytes32)

@external
@view
def function24_fc6ced43(free0: uint256, free1: uint256, argument0: String[20], argument1: uint256) -> (uint256[4], uint256):
    assert free0 == min(49985192778940329101822716908357454961072788287313737056318933817267232566451, 27847245634164304035970844783034963113511008094405750078818884588223463397487), "text 2702952328"
    group6: uint256[4] = [(block.timestamp % 2**8), (free1 % 2**128), argument1, len(self.var0)]
    group7: Record = self._fill0(msg.sender, min(13, argument1))
    group7.count = argument1
    group8: bytes32[3] = empty(bytes32[3])
    for place in range(4):
        group6[place] = argument1
    return group6, convert(self.var2, uint256)

@external
@pure
def function12_75d6ffba(free0: uint256, free1: uint256, free2: uint256) -> int128:
    assert free0 > 15457802696602601809, "text 1125771436"
    if free1 > 18340902844422355541:
        raise "text 2568464022"
    return -convert(free2, int128)

@external
@pure
def function9_2d702f53(free0: uint256) -> (Record, uint256):
    return Record({count: max(8572975774582315885119235203186888902905389455148871537601372914342227752191, 57701399308223239232034407585712792576517677663868074193646493357536690308093), owner: 0x00Ab2e7C685C4FAa2C3b252E7EBb09b769FbE93F, open: True}), (free0 % 2**160)

@external
def function19_89a4e4a1(argument0: address, argument1: String[20], argument2: int128, by_whom: address = msg.sender):
    self._function19_89a4e4a1(argument0, argument1, argument2, by_whom)

@external
@view
def function22_5480c5b9(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, argument0: int128 = 71476357052437837631458075242119383851, argument1: uint256 = 48782912607439764324104384775683450070074656558923784616628147727917976998216, argument2: bytes32 = 0x2db8d9db00a8ac227214580ca6cbae89d6d99158598e7904333fd9f32ce31222, argument3: bytes32 = 0x00000000000000000000000000000000000000000000000000000000000000b6) -> (uint256, Record):
    return self._function22_5480c5b9(free0, free1, free2, free3, free4, free5, argument0, argument1, argument2, argument3)

@external
def function14_65919946():
    local0: address = msg.sender
    local1: bytes32 = convert(convert(self.var2, uint256), bytes32)
    for n in range(6):
        self.result0 = n

@external
def function17_720dd5be(free0: uint256, free1: uint256, free2: uint256, argument0: uint256, argument1: bytes32):
    local2: address = convert(keccak256(convert(len(self.var0), bytes32)), address)
    local3: bytes32 = convert(argument0, bytes32)
    assert free0 < 991893199166253165, "text 897552199"
    if free1 < 5572547557185822543:
        raise "text 3155225539"
    for i in range(8):
        word: uint256 = free2
        self.result4 = convert(word, int128) + 1
        self.result3 = word

@external
@nonreentrant("lock")
def function0_f5211cd2(free0: uint256, free1: uint256, free2: uint256, argument0: bool, argument1: address, argument2: address, argument3: address):
    assert free0 != (block.timestamp % 2**64), "text 4284948718"
    if free1 != convert(convert(argument3, bytes32), uint256):
        raise "text 1578079695"
    log Event0_1b56d75b(argument3, (max(50835233708902147387962123339324757709333809131190921270009562125722715246779, convert(convert(argument1, bytes32), uint256)) > 7), convert((1 % 1000 + (free2 % 2**160) % 77) % 100, int128), convert(convert(argument2, bytes32), uint256))

@external
def function15_eab80713(free0: uint256, free1: uint256, free2: uint256, argument0: bytes32, argument1: uint256, argument2: address):
    self._function15_eab80713(free0, free1, free2, argument0, argument1, argument2)

@external
@nonreentrant("lock")
def function1_cc1c993b(free0: uint256, free1: uint256, free2: uint256, argument0: uint256, argument1: int128):
    self._function1_cc1c993b(free0, free1, free2, argument0, argument1)

@external
def function18_e9b20e75(free0: uint256):
    local0: bytes32 = convert(block.timestamp, bytes32)
    if free0 == (len(self.var0) % 2**160):
        raise "text 3068847432"
    self.result5 = bitwise_xor(convert(convert(Callee(msg.sender).owner(), bytes32), uint256), convert(convert(Callee(msg.sender).owner(), bytes32), uint256))

@external
@pure
def function10_1cde7a76(free0: uint256, argument0: uint256, argument1: uint256) -> address:
    return convert(keccak256(convert(free0, bytes32)), address)

@external
@pure
def function7_39db7ef6(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, free6: uint256, argument0: uint256, argument1: String[20], argument2: address = 0x005A34dA0bc37C4eb8728D02486b965f75b2C2e8) -> (bytes32, address):
    local3: int128 = convert(min(convert(convert(argument2, bytes32), uint256), (free0 % 2**8)) % 100, int128)
    local4: bytes32 = convert(max(max(convert(convert(argument2, bytes32), uint256), convert(convert(argument2, bytes32), uint256)), (free1 % 2**160)), bytes32)
    local5: int128 = convert(convert(convert(argument2, bytes32), uint256) % 100, int128)
    local6: bytes32 = convert(convert(convert(argument2, bytes32), uint256), bytes32)
    local7: address = argument2
    local8: address = argument2
    local9: address = 0x001C10e722f07aCEa428166CcF9F9Bd48144343C
    local10: address = 0x00213C99AAD07041c241F07FBd42e9e9A863005D
    if free2 < 8308680222452482533:
        raise "text 3206738490"
    assert free3 == (free4 % 2**128), "text 2170406429"
    return convert(min((free5 % 2**8), 4), bytes32), convert(keccak256(convert(free6, bytes32)), address)

@external
@view
def function4_fe0128d1(free0: uint256, free1: uint256, argument0: bool, argument1: uint256) -> (uint256, uint256, bytes32):
    assert free0 != argument1, "text 2546566261"
    return self.var1[convert(argument1, bytes32)][argument1 % 1000000000], (free1 % 2**160), convert(min(convert(CONSTANT0, uint256), argument1), bytes32)

@external
@pure
def function8_f094dbe1(free0: uint256, argument0: bool, argument1: bytes32) -> uint256:
    return (free0 % 2**8)

@external
@view
def function21_8ce7b1b2(free0: uint256, argument0: uint256, argument1: int128, argument2: uint256, argument3: bytes32) -> (uint256, uint256[4]):
    local4: address = 0x00985789700c25D0D0e5BcfFfe0C265ea93BB8A7
    group0: uint256[4] = [convert(CONSTANT0, uint256), (free0 % 2**160), (block.timestamp % 2**64), 54125531298053845679782814374200922499622541295462357670998861259699573433442]
    group1: Record = empty(Record)
    group1.owner = local4
    group2: bytes32[3] = empty(bytes32[3])
    return convert(self.var2, uint256), group0

@external
@pure
def function11_d5d54485(free0: uint256, free1: uint256, free2: uint256) -> (String[20], address, address):
    local0: address = 0x004649f760B368fd97D41598986b6204896BEfC9
    assert free0 == convert(convert(local0, bytes32), uint256), "text 2982779657"
    return "text 2617574039", convert(keccak256(convert(free1, bytes32)), address), convert(keccak256(convert(free2, bytes32)), address)

@external
@nonreentrant("lock")
def function5_ecee80eb(free0: uint256, argument0: bytes32, argument1: String[20], argument2: String[20]):
    self._function5_ecee80eb(free0, argument0, argument1, argument2)

@external
@pure
def function13_fc39941b(free0: uint256, free1: uint256, free2: uint256, argument0: uint256, argument1: bytes32) -> int128:
    if free0 != max(convert(argument1, uint256), convert(argument1, uint256)):
        raise "text 3262447715"
    if free1 == min(convert(argument1, uint256), argument0):
        raise "text 2123525079"
    return -convert(free2, int128)

@external
@view
def function3_fc75c3(free0: uint256, free1: uint256, argument0: uint256, argument1: uint256, argument2: address = 0x000A3FaC3CBb8710FfEC19FBAb9EfC4E1eaC2891) -> uint256:
    assert free0 != len(self.var0), "text 1279390378"
    if free1 < 18410949364404579724:
        raise "text 2596936818"
    return len(self.var0)
