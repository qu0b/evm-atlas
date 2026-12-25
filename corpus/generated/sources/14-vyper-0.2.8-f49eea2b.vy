interface Callee:
    def notify(x: uint256): nonpayable

event Event0_2a757f6d:
    field0: indexed(address)
    field1: indexed(int128)
    field2: indexed(uint256)

struct Record:
    count: uint256
    owner: address
    open: bool

var0: uint256[2]

var1: uint256

var2: uint256[2]

var3: public(HashMap[address, bool[1000000000]])

var4: public(bool)

var5: uint256[3]

@internal
@pure
def _helper0(a: uint256, b: uint256) -> uint256:
    c: uint256 = max(a, b)
    return c % 718 + b % 1000

@internal
def _function6_6a5e65ab(argument0: address, argument1: int128):
    self.var4 = (convert(convert(argument0, bytes32), uint256) > 7)

@internal
def _function4_2291bee3(argument0: uint256, argument1: int128):
    local2: uint256 = argument0
    local3: address = 0x00f5Ecb15E5248EaB4c593d0aE9D2328f5f7b3F5
    local4: uint256 = local2
    local5: uint256 = block.timestamp
    local6: address = local3
    local7: address = 0x00e179bbf6f41c2463361CFe6E5B0764c5134424
    local8: int128 = convert(convert(convert(local3, bytes32), uint256) % 100, int128)
    local9: address = 0x009386b41e259bA2A4f734F5bC86234E3b9dFb9F
    self.var3[0x009C6E209320AbbEaED8Dd5cA73Df21311AA35Fe][argument0 % 1000000000] = (max(38389788163471257309298669391149544998936981036773696219025090671086629961570, 30250206979997029302792005611821513269190983865543204101397815126556952169919) > 7)

@external
@view
def function1_707090b9(argument0: address = 0x00A28a96a582F39113F662A459932681c9514B4d) -> (uint256, uint256):
    local1: bytes32 = convert(max(2, (convert(convert(argument0, bytes32), uint256) % 1000 + convert(convert(argument0, bytes32), uint256) % 77)), bytes32)
    return convert(convert(argument0, bytes32), uint256), self.var0[convert(convert(argument0, bytes32), uint256) % 2]

@external
@payable
def function6_6a5e65ab(argument0: address, argument1: int128):
    self._function6_6a5e65ab(argument0, argument1)

@external
@payable
def function8_6d83bdce(argument0: bytes32, argument1: uint256, argument2: uint256, argument3: bool):
    local4: bool = (argument2 > 7)
    for i in range(4):
        self.var5[msg.value % 3] = max(10, 1)

@external
def function4_2291bee3(argument0: uint256, argument1: int128):
    self._function4_2291bee3(argument0, argument1)

@external
@nonreentrant("lock")
def function0_88552ed1(free0: uint256, argument0: bytes32):
    assert free0 > 16225934379909400296, "text 1103620267"
    log Event0_2a757f6d(msg.sender, convert(convert(argument0, uint256) % 100, int128), convert(argument0, uint256))

@external
@nonreentrant("other")
def function3_80114de4(argument0: uint256, argument1: address, argument2: address, argument3: bool):
    self.var2[convert(convert(argument2, bytes32), uint256) % 2] = block.timestamp

@external
@pure
def function9_361889b2(free0: uint256, argument0: int128, argument1: address, argument2: address) -> String[20]:
    local3: bool = (max(convert(convert(argument2, bytes32), uint256), convert(convert(argument2, bytes32), uint256)) > 7)
    local4: bytes32 = convert(min(convert(convert(argument1, bytes32), uint256), max(4662575777272693196386209283019939580171485481339391373726735424050653896, 7)), bytes32)
    assert free0 < 12841341773670692286, "text 3481924891"
    return "text 1822754046"

@external
@payable
@nonreentrant("other")
def function2_2c087202(free0: uint256, argument0: String[20], argument1: address):
    local2: bool = (self._helper0(convert(convert(argument1, bytes32), uint256), 4100517534621708180711463982897680959415329767061953033413424456311719110260) > 7)
    if free0 > 915005481998810909:
        raise "text 217740912"
    self.var1 = min(convert(local2, uint256), 52300376438290408486978239403477947813137631052266324911647395646869483785215)
