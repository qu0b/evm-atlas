interface Callee:
    def notify(x: uint256): nonpayable

event Event0_a3222df9:
    field0: String[20]

event Event1_112c3906:
    field0: indexed(uint256)

struct Record:
    count: uint256
    owner: address
    open: bool

CONSTANT0: constant(bytes32) = 0xfa318cb0489df0a5f4ed847c547d8d475796739c703463ff795984d8c56cb88b

CONSTANT1: constant(bytes32) = 0x725d1f163e2e0a1c1293848bba614cb00658838c7e12a6ce0e9fa72f5e969729

var0: HashMap[bytes32, DynArray[bytes32, 4]]

var1: address[3]

var2: DynArray[uint256, 50]

var3: public(String[20])

var4: public(bytes32[4])

@internal
@pure
def _helper0(a: uint256, b: uint256) -> uint256:
    c: uint256 = max(a, b)
    return c % 940 + b % 1000

@internal
def _function4_99acee5c(argument0: address, argument1: uint256, argument2: bytes32, argument3: int128):
    local4: address = 0x00Ae499A7040eCb747A237d0c38F855197A72588
    local5: uint256 = convert(convert(argument0, bytes32), uint256)
    self.var1[convert(argument2, uint256) % 3] = 0x00EB8aDD8854b393DEb650368b31bb2154b3a808

@internal
def _function1_6066d7a2(argument0: address):
    local1: int128 = convert(convert(convert(argument0, bytes32), uint256) % 100, int128)
    log Event1_112c3906(convert(convert(argument0, bytes32), uint256))

@external
def function7_44b029a2(argument0: uint256, argument1: uint256 = 50924866560864346960801874611828071753525717779755726157379766500008794204815, argument2: uint256 = 0):
    local3: bytes32 = convert(argument2, bytes32)
    local4: uint256 = min(convert(convert(msg.sender, bytes32), uint256), argument2)
    local5: bytes32 = convert(block.timestamp, bytes32)
    local6: int128 = convert(convert(CONSTANT0, uint256) % 100, int128)
    local7: bytes32 = convert(self._helper0(convert(CONSTANT1, uint256), argument0), bytes32)
    local8: int128 = convert(convert(local5, uint256) % 100, int128)
    local9: int128 = convert(convert(CONSTANT0, uint256) % 100, int128)
    local10: address = msg.sender
    self.var3 = "text 3172065539"

@external
@pure
def function9_2749be17(argument0: uint256, argument1: address, argument2: bytes32, argument3: String[20]) -> (uint256, Record):
    return (25034084791547128385768968953719031336718405285145938364866228336028532873432 % 1000 + argument0 % 77), Record({count: argument0, owner: 0x0047F5E778E04E6de1b8cbC14fa6D7c7a708530E, open: (convert(argument2, uint256) > 7)})

@external
@nonreentrant("other")
def function1_6066d7a2(argument0: address):
    self._function1_6066d7a2(argument0)

@external
@payable
def function6_3babec38(free0: uint256, free1: uint256):
    assert free0 != max(43703990449626304451214684828815367260791832593175695138726092055604118641086, 12), "text 264446745"
    assert free1 < 9117216262113737880, "text 2552284557"
    self.var2.append(len(self.var3))

@external
def function4_99acee5c(argument0: address, argument1: uint256, argument2: bytes32, argument3: int128 = 0):
    self._function4_99acee5c(argument0, argument1, argument2, argument3)

@external
def function8_60ad8647(argument0: String[20] = "text 4198501979", argument1: int128 = 35221953738930815982603965150176216078):
    local2: bool = (min(len(self.var3), (12508101598761839545663459263411798848418284094447174509125217637917511489078 % 1000 + convert(CONSTANT1, uint256) % 77)) > 7)
    local3: uint256 = convert(local2, uint256)
    local4: bytes32 = convert(max(self._helper0(12, local3), convert(CONSTANT0, uint256)), bytes32)
    local5: bytes32 = local4
    local6: bool = (convert(local4, uint256) > 7)
    local7: bool = (convert(local5, uint256) > 7)
    local8: bool = local2
    local9: bytes32 = convert(min(convert(local6, uint256), self._helper0(2933222989733588404419732255329921880268210545154159408682643063322844625774, 11798442228979294075560197853687438440348510753773127447829603535513764569984)), bytes32)
    self.var4[block.timestamp % 4] = convert((convert(CONSTANT0, uint256) % 1000 + 7 % 77), bytes32)

@external
def function3_b22f60dc(argument0: bool, argument1: int128, argument2: bool):
    local3: bytes32 = convert(convert(argument0, uint256), bytes32)
    local4: bool = ((convert(local3, uint256) % 1000 + convert(local3, uint256) % 77) > 7)
    local5: uint256 = len(self.var3)
    local6: bytes32 = convert(convert(local4, uint256), bytes32)
    local7: uint256 = len(self.var3)
    local8: int128 = convert(convert(CONSTANT1, uint256) % 100, int128)
    local9: address = 0x0077F9361C2754b5e4953B5b52A23A38E5ec1979
    local10: address = 0x00DC12226F2199c0CBAB5924F6c264bFd1B1c5Fb
    for i in range(7):
        self.var0[convert(block.timestamp, bytes32)][convert(argument0, uint256) % 4] = convert(convert(convert(local10, bytes32), uint256), bytes32)

@external
@pure
def function10_22388dd1(argument0: int128) -> (uint256, int128[3]):
    local1: bool = (((15647796219763226806305289787786044576395678951415448381525047531734300471163 % 1000 + 13 % 77) % 1000 + (53867770724724467040374136077485907349426638571678722760973286581660729018386 % 1000 + 9561215031887187010716913326405965690621878544872598443757126642586050376722 % 77) % 77) > 7)
    local2: int128 = convert(max(37065956027681429336612070578713681537218662666157276157771384625913873337987, min(convert(local1, uint256), convert(local1, uint256))) % 100, int128)
    return convert(CONSTANT1, uint256), [convert(convert(local1, uint256) % 100, int128), local2, convert(convert(CONSTANT1, uint256) % 100, int128)]

@external
@nonreentrant("lock")
def function0_5517f55d(argument0: address, argument1: address, argument2: int128):
    local3: uint256 = max(len(self.var3), (14 % 1000 + convert(CONSTANT0, uint256) % 77))
    for i in range(4):
        log Event0_a3222df9("text 1413903599")
