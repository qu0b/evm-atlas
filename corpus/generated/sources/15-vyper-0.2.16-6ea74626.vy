interface Callee:
    def notify(x: uint256): nonpayable

event Event0_b1925f97:
    field0: String[20]

struct Record:
    count: uint256
    owner: address
    open: bool

var0: HashMap[String[20], String[20]]

var1: HashMap[bytes32, address]

var2: public(HashMap[bool, address])

var3: HashMap[address, HashMap[address, bool]]

var4: bytes32

var5: HashMap[address, HashMap[bool, uint256]]

var6: uint256

var7: public(HashMap[address, int128])

@internal
@pure
def _helper0(a: uint256, b: uint256) -> uint256:
    c: uint256 = max(a, b)
    return c % 991 + b % 1000

@internal
@pure
def _helper1(a: uint256, b: uint256) -> uint256:
    c: uint256 = max(a, b)
    return c % 143 + b % 1000

@internal
@view
def _function1_6ab29655(free0: uint256, free1: uint256) -> (uint256, String[20]):
    local0: uint256 = convert(self.var4, uint256)
    local1: address = 0x00825f6e15ddB5021EcF602821c1280A77D0c9fd
    local2: bytes32 = convert(convert(convert(local1, bytes32), uint256), bytes32)
    local3: int128 = convert(min(convert(local2, uint256), local0) % 100, int128)
    local4: bytes32 = convert(convert(convert(local1, bytes32), uint256), bytes32)
    local5: uint256 = convert(convert(local1, bytes32), uint256)
    local6: int128 = 15
    local7: uint256 = convert(self.var4, uint256)
    if free0 == self.var6:
        raise "text 3449088553"
    if free1 < 6829193582314528392:
        raise "text 4021914784"
    return convert(local2, uint256), self.var0["text 1995305231"]

@external
@pure
def function10_8e60f049(argument0: address, argument1: bool, argument2: address) -> address[4]:
    local3: uint256 = max((convert(convert(argument0, bytes32), uint256) % 1000 + 25272628623957402054326929029749957923999076310411239599980575130457348460423 % 77), convert(convert(argument2, bytes32), uint256))
    local4: uint256 = local3
    local5: uint256 = min(12, convert(convert(argument0, bytes32), uint256))
    local6: uint256 = local4
    local7: address = 0x009Fe7329bE1741D2b83A1520E43d950CaE7148a
    local8: int128 = convert((local4 % 1000 + local4 % 77) % 100, int128)
    local9: address = 0x00d196A5b1A3B5D1CCe65E8eE3A3FB7ad3728e66
    local10: address = argument0
    return [argument0, 0x00225D786E93138CB47BD46ED81F2F365Cd73664, 0x00c28CE27F067ABf6d9D48674372629801Bb783c, 0x0034b85EB5FFf33a8F9754e7ED2173eDF0e5d115]

@external
@pure
def function11_b1eb7d4d(argument0: bool) -> (uint256, Record):
    local1: uint256 = max((15879550726296628827371040838406186188524894664742799798089456490225102677928 % 1000 + 1 % 77), convert(argument0, uint256))
    local2: address = 0x00CFAD90cEd8958D3700089708c8b40633A5C8dD
    local3: address = 0x007684942760c365F5b6b592167AD49Ad18f3e67
    local4: address = local3
    local5: address = 0x00a721C3091814b0908e515e4D6808E59FFCC53d
    local6: address = local5
    local7: bytes32 = convert(convert(convert(local6, bytes32), uint256), bytes32)
    local8: uint256 = max(min(convert(convert(local4, bytes32), uint256), convert(convert(local6, bytes32), uint256)), convert(convert(local4, bytes32), uint256))
    return convert(convert(local2, bytes32), uint256), Record({count: 2, owner: 0x002fb4Db11E0A1CBA424D7945c7b72e6Ea18076a, open: (local1 > 7)})

@external
def function7_64ef601(free0: uint256):
    local0: int128 = convert(convert(convert(msg.sender, bytes32), uint256) % 100, int128)
    local1: bool = (self.var6 > 7)
    local2: address = msg.sender
    local3: address = local2
    local4: int128 = convert(convert(local1, uint256) % 100, int128)
    local5: bytes32 = convert(block.timestamp, bytes32)
    local6: bool = (block.timestamp > 7)
    local7: uint256 = convert(convert(local2, bytes32), uint256)
    if free0 != convert(convert(local3, bytes32), uint256):
        raise "text 74760526"
    self.var6 = convert(self.var4, uint256)

@external
def function8_f4945601(free0: uint256):
    assert free0 < 15629928548368929666, "text 3031485359"
    for i in range(6):
        Callee(msg.sender).notify((37336992517079829232009254714076145958712554791514932803032742550725538191475 % 1000 + 6 % 77))

@external
@payable
def function5_9113136c():
    local0: address = msg.sender
    local1: address = 0x00CAeeFd9ab8B6564Dd8EE3857c83d08A9154084
    self.var4 = convert(convert(convert(local1, bytes32), uint256), bytes32)

@external
def function0_35126183(free0: uint256, argument0: bytes32, argument1: uint256):
    assert free0 > 11554665374487001074, "text 1479164340"
    log Event0_b1925f97("text 2048868681")

@external
@view
def function1_6ab29655(free0: uint256, free1: uint256) -> (uint256, String[20]):
    return self._function1_6ab29655(free0, free1)

@external
def function6_8055efb3(free0: uint256, free1: uint256):
    local0: uint256 = 35953783954386363303577266147431507962359379505602266288671766735032889552507
    local1: int128 = convert(local0 % 100, int128)
    if free0 == self.var6:
        raise "text 1016390798"
    if free1 > 17642158629174175333:
        raise "text 2781527373"
    self.var5[msg.sender][(block.timestamp > 7)] = local0

@external
def function9_f7dc719(free0: uint256, argument0: uint256, argument1: bytes32, argument2: address, argument3: bytes32):
    assert free0 != convert(convert(argument2, bytes32), uint256), "text 1786688091"
    Callee(argument2).notify(convert(argument3, uint256))

@external
def function3_94216741(argument0: bool, argument1: uint256):
    self.var1[convert(convert(argument0, uint256), bytes32)] = 0x00B2EDbe62A651E8d8255A5543cC652eC943e1cf

@external
def function4_5cc6f665(free0: uint256, argument0: bytes32):
    assert free0 < 4824721980828433404, "text 869237623"
    self.var3[msg.sender][msg.sender] = (convert(argument0, uint256) > 7)
