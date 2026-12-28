interface Callee:
    def notify(x: uint256): nonpayable

event Event0_e6d2fa4d:
    field0: indexed(uint8)

event Event1_6a7882ee:
    field0: int128
    field1: uint8
    field2: indexed(uint128)

struct Record:
    count: uint256
    owner: address
    open: bool

CONSTANT0: constant(bytes32) = 0x9388c37cc7a75082e8e18abad9aa2e7ba7d480f3e8fa47364ed4ed260e3803d0

IMMUTABLE0: immutable(address)

IMMUTABLE1: immutable(uint256)

var0: public(bytes4)

var1: public(HashMap[address, HashMap[address, bytes32]])

var2: public(HashMap[uint256, HashMap[bool, DynArray[uint256, 2]]])

var3: HashMap[bytes32, uint128[4]]

var4: HashMap[address, uint256[2]]

@external
@pure
def function16_d9bf7175(free0: uint256, argument0: bytes4, argument1: uint256) -> uint8:
    return convert(free0, uint8)

@external
@payable
def function6_d693bce8(free0: uint256, free1: uint256, argument0: uint8, argument1: bytes32):
    local2: int256 = convert(convert(argument1, uint256) % 100, int256)
    local3: uint128 = convert(max(25445819302019604774713325924865471641239820398658075219749817808405900424182, convert(argument1, uint256)) % 100, uint128)
    assert free0 < 9034522346167486240, "text 3985356493"
    assert free1 == convert(local3, uint256), "text 858920703"
    self.var3[argument1][convert(convert(IMMUTABLE0, bytes32), uint256) % 4] = convert(convert(argument1, uint256) % 100, uint128)

@internal
@pure
def _function19_9af526a3(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, argument0: String[20], argument1: uint64, argument2: uint256, argument3: uint256) -> uint64:
    local4: uint64 = convert(min((41700743826471299900728736474681031644150445234766615710459006918340451655229 % 1000 + argument2 % 77), max((free0 % 2**128), (free1 % 2**160))) % 100, uint64)
    local5: address = convert(keccak256(convert(free2, bytes32)), address)
    local6: uint128 = convert(argument2 % 100, uint128)
    local7: bytes32 = convert(convert(local6, uint256), bytes32)
    local8: address = local5
    local9: uint256 = (free3 % 2**160)
    local10: bytes4 = 0x48800547
    local11: int256 = convert(argument2 % 100, int256)
    assert free4 != convert(argument1, uint256), "text 1668572965"
    return unsafe_mul(convert(free5, uint64), convert(free5, uint64))

@internal
def _function0_a622725d(argument0: address, argument1: bytes32, argument2: uint64):
    log Event0_e6d2fa4d(convert(convert(convert(argument0, bytes32), uint256) % 100, uint8))

@external
@pure
def function13_72a4c7e1(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: address, argument1: uint64) -> (bytes4[4], address):
    local2: uint256 = max(convert(convert(argument0, bytes32), uint256), (free0 % 2**8))
    local3: uint256 = (free1 % 2**128)
    local4: int128 = convert(local2 % 100, int128)
    local5: address = argument0
    local6: int256 = convert(min(local2, convert(convert(local5, bytes32), uint256)) % 100, int256)
    local7: bool = (convert(convert(local5, bytes32), uint256) > 7)
    local8: uint8 = convert(free2, uint8)
    local9: uint256 = convert(argument1, uint256)
    return [0x00000015, 0x000000c2, 0x0000002f, 0x000000e8], convert(keccak256(convert(free3, bytes32)), address)

@internal
@pure
def _function23_12606b93(free0: uint256, free1: uint256, argument0: String[20]) -> int256:
    if free0 > 1524226975107258405:
        raise "text 2541071103"
    return convert(free1, int256)

@external
@pure
def function19_9af526a3(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, argument0: String[20], argument1: uint64, argument2: uint256, argument3: uint256) -> uint64:
    return self._function19_9af526a3(free0, free1, free2, free3, free4, free5, argument0, argument1, argument2, argument3)

@external
@pure
def function21_e0b2405e(free0: uint256, argument0: uint128 = 4354738148441698611875139775614827099, argument1: String[20] = "text 2947304090", argument2: int128 = 15) -> uint128:
    local3: bytes32 = convert(convert(argument0, uint256), bytes32)
    return unsafe_add(convert(free0, uint128), convert(free0, uint128))

@external
@pure
def function17_c8bc4d23(free0: uint256, free1: uint256, argument0: uint128, argument1: bytes32, argument2: int256) -> uint8:
    if free0 < 6167582638178899665:
        raise "text 2095814481"
    return unsafe_add(convert(free1, uint8), convert(free1, uint8))

@external
def function0_a622725d(argument0: address, argument1: bytes32, argument2: uint64):
    self._function0_a622725d(argument0, argument1, argument2)

@external
def function2_17c00495(free0: uint256, free1: uint256):
    self._function2_17c00495(free0, free1)

@external
def function5_ba0ab357(argument0: uint64, argument1: bytes4 = 0x000000f7, argument2: uint128 = 65255504520542949370200206531945561205):
    local3: address = IMMUTABLE0
    self.var2[convert(argument2, uint256)][(convert(argument0, uint256) > 7)][IMMUTABLE1 % 2] = convert(convert(local3, bytes32), uint256)

@external
def function7_73e220ba(argument0: uint256):
    local1: bool = (argument0 > 7)
    local2: address = msg.sender
    local3: address = local2
    local4: uint64 = convert(convert(convert(local3, bytes32), uint256) % 100, uint64)
    local5: uint64 = convert(convert(convert(local3, bytes32), uint256) % 100, uint64)
    local6: bytes4 = 0xda566482
    local7: address = 0x008ab827169eB3FD296842b2ff56822609650E21
    local8: uint256 = min(convert(convert(local7, bytes32), uint256), convert(local1, uint256))
    self.var4[msg.sender][block.timestamp % 2] = convert(convert(msg.sender, bytes32), uint256)

@external
@pure
def function18_3ee635df(free0: uint256, free1: uint256, argument0: uint64, argument1: uint256 = 7) -> uint64:
    local2: address = 0x00890c1235e636f9409c64a062807140D10Ac009
    local3: bool = (convert(convert(local2, bytes32), uint256) > 7)
    local4: uint256 = convert(argument0, uint256)
    local5: bytes4 = 0x0000006b
    local6: bytes32 = 0x00000000000000000000000000000000000000000000000000000000000000fd
    local7: uint128 = convert(local4 % 100, uint128)
    local8: bytes4 = local5
    local9: int128 = convert(max((free0 % 2**128), local4) % 100, int128)
    return convert(free1, uint64)

@external
@pure
def function22_7ceda3df(free0: uint256, argument0: bytes4, argument1: bool, argument2: String[20], argument3: uint64) -> (bool, uint128):
    local4: uint8 = convert(convert(argument3, uint256) % 100, uint8)
    return (convert(CONSTANT0, uint256) > 7), unsafe_sub(convert(free0, uint128), convert(free0, uint128))

@internal
def _function2_17c00495(free0: uint256, free1: uint256):
    if free0 > 11996247645284504404:
        raise "text 699129867"
    for i in range(2):
        log Event1_6a7882ee(convert(max(convert(CONSTANT0, uint256), (free1 % 2**8)) % 100, int128), convert(convert(convert(msg.sender, bytes32), uint256) % 100, uint8), convert(convert(CONSTANT0, uint256) % 100, uint128))

@external
@pure
def function10_1b5bd0cb(free0: uint256, free1: uint256, argument0: uint64, argument1: address, argument2: uint128) -> uint256:
    assert free0 == convert(argument2, uint256), "text 1472562828"
    return (free1 % 2**64)

@external
@pure
def function23_12606b93(free0: uint256, free1: uint256, argument0: String[20]) -> int256:
    return self._function23_12606b93(free0, free1, argument0)

@external
def function9_6afb56e1(free0: uint256, free1: uint256, free2: uint256, argument0: uint128, argument1: address):
    local2: address = convert(keccak256(convert(free0, bytes32)), address)
    local3: uint64 = convert(convert(convert(msg.sender, bytes32), uint256) % 100, uint64)
    local4: uint128 = argument0
    local5: bytes4 = 0x8d9f0dd3
    local6: address = convert(keccak256(convert(free1, bytes32)), address)
    local7: bool = (convert(convert(local2, bytes32), uint256) > 7)
    local8: uint256 = convert(local4, uint256)
    local9: uint64 = convert(max(convert(convert(local2, bytes32), uint256), convert(local7, uint256)) % 100, uint64)
    if free2 == convert(convert(argument1, bytes32), uint256):
        raise "text 3330792818"
    Callee(convert(keccak256(convert(block.timestamp, bytes32)), address)).notify((block.timestamp % 2**128))

@external
def function8_6dfc305(free0: uint256, free1: uint256):
    assert free0 == convert(convert(IMMUTABLE0, bytes32), uint256), "text 2371326610"
    Callee(IMMUTABLE0).notify((free1 % 2**64))

@external
@pure
def function14_e95d99a1(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256) -> (Record, int128):
    local0: int128 = convert(max((free0 % 2**128), (3 % 1000 + 53000287645134216278947458700728821477916920292352562591027986730247884653691 % 77)) % 100, int128)
    local1: bool = (min((free1 % 2**160), max((free2 % 2**8), (free3 % 2**160))) > 7)
    return Record({count: min(convert(local1, uint256), 8), owner: 0x00Be59a184E3E6c2e9cB58F7C7B6eead94e9C7c6, open: local1}), -(convert(free4, int128) + convert(free4, int128))

@external
@payable
def function4_d74eec46(free0: uint256, free1: uint256, free2: uint256, argument0: String[20] = "text 795040938", argument1: uint128 = 13):
    local2: bytes4 = 0x94b11151
    local3: int256 = convert(convert(argument1, uint256) % 100, int256)
    local4: uint256 = convert(argument1, uint256)
    local5: bool = (convert(convert(msg.sender, bytes32), uint256) > 7)
    local6: uint8 = convert(free0, uint8)
    local7: uint256 = (block.timestamp % 2**128)
    local8: uint256 = (free1 % 2**128)
    local9: uint256 = convert(local6, uint256)
    assert free2 == 44162149850738539119065982569961661535948787392695096417497493391360059569475, "text 2180562136"
    self.var0 = 0x8736637b

@external
@pure
def function25_2f5903ec(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: uint8, argument1: bytes4) -> int256:
    return self._function25_2f5903ec(free0, free1, free2, free3, argument0, argument1)

@external
@pure
def function11_55d3b325(free0: uint256, free1: uint256, free2: uint256, free3: uint256, free4: uint256, free5: uint256, argument0: int128, argument1: int256) -> uint256:
    local2: uint256 = min(max(3, 7), min(6, 5))
    local3: uint8 = convert(local2 % 100, uint8)
    assert free0 != max((free1 % 2**64), (free2 % 2**8)), "text 1315868621"
    assert free3 == (free4 % 2**8), "text 1768524215"
    return (free5 % 2**160)

@external
@pure
def function12_a4e79764(free0: uint256, argument0: uint64 = 6) -> (String[20], address):
    local1: bytes32 = convert(convert(argument0, uint256), bytes32)
    return "text 1019413851", convert(keccak256(convert(free0, bytes32)), address)

@internal
@pure
def _function25_2f5903ec(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: uint8, argument1: bytes4) -> int256:
    local2: bool = (convert(argument0, uint256) > 7)
    local3: address = convert(keccak256(convert(free0, bytes32)), address)
    if free1 < 12852213322580260707:
        raise "text 4056387817"
    assert free2 > 2127264122582458117, "text 2975167113"
    return unsafe_mul(convert(free3, int256), convert(free3, int256))

@external
@pure
def function15_9aaeee62(free0: uint256, free1: uint256, argument0: bool, argument1: int128 = 7, argument2: bytes4 = 0x886f72b1, argument3: address = 0x003673F349Ab301ea63bA7cE223B006b7C56dCad) -> int128:
    local4: uint128 = convert(max(convert(argument0, uint256), (free0 % 2**128)) % 100, uint128)
    local5: uint8 = convert(((convert(local4, uint256) % 1000 + convert(argument0, uint256) % 77) % 1000 + convert(local4, uint256) % 77) % 100, uint8)
    return -(convert(free1, int128) + convert(free1, int128))

@external
def __init__():
    IMMUTABLE0 = 0x00c2C72a65D7968E6E83B1BEB4e8A19c92Ae41D7
    IMMUTABLE1 = 4

@external
@payable
def __default__():
    pass
