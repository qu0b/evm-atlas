interface Callee:
    def notify(x: uint256): nonpayable

event Event0_806e5d59:
    pass

event Event1_fc476b3e:
    pass

event Event2_e1c97ee6:
    field0: String[20]

event Event3_6ae15e91:
    pass

struct Record:
    count: uint256
    owner: address
    open: bool

CONSTANT0: constant(bytes32) = 0xe610c759b1242d4795d41e556fb8ed6368564c70fb6d6efb5fa3d9d065bc8fca

CONSTANT1: constant(bytes32) = 0xea05166486af2d61a3ea3610aa06feef28983bef8fc242adc0efabfea801c894

var0: bytes4

var1: Record

var2: bool[5]

var3: HashMap[address, uint8[3]]

var4: uint8

var5: HashMap[address, int256]

@internal
@pure
def _helper0(a: uint256, b: uint256) -> uint256:
    c: uint256 = max(a, b)
    return c % 768 + b % 1000

@internal
@pure
def _helper1(a: uint256, b: uint256) -> uint256:
    c: uint256 = max(a, b)
    return c % 240 + b % 1000

@external
@view
def function5_716bd2ab(free0: uint256, free1: uint256, argument0: uint256, argument1: uint256, argument2: bool, argument3: address = 0x00D6bAa2640b0255FD6461a1e0d9c23b9069F52C) -> bytes4:
    local4: bytes32 = convert(argument0, bytes32)
    local5: uint64 = convert(convert(convert(argument3, bytes32), uint256) % 100, uint64)
    if free0 > 6274272749292705057:
        raise "text 3326893669"
    if free1 != convert(local4, uint256):
        raise "text 1940953367"
    return self.var0

@external
@pure
def function14_ee0134dd() -> (uint128[4], address):
    local0: bytes32 = 0x00000000000000000000000000000000000000000000000000000000000000cb
    local1: int256 = convert(max((convert(local0, uint256) % 1000 + 2 % 77), 6278706322425428709759023274868066166782054903212084150050394391337849891613) % 100, int256)
    return [convert((convert(local0, uint256) % 1000 + convert(local0, uint256) % 77) % 100, uint128), convert(convert(local0, uint256) % 100, uint128), convert((convert(local0, uint256) % 1000 + convert(local0, uint256) % 77) % 100, uint128), convert(self._helper0(convert(local0, uint256), convert(local0, uint256)) % 100, uint128)], 0x00ddb36fe599D75871AEb33b2E990e6f11c7BBce

@external
def function1_f6d0d915(free0: uint256, free1: uint256, argument0: uint64 = 3, argument1: uint8 = 7):
    local2: address = msg.sender
    if free0 < 7298317585387936747:
        raise "text 574296257"
    assert free1 < 17807791202251585612, "text 3689811107"
    for i in range(4):
        log Event1_fc476b3e()

@internal
def _function2_2b191e5c(free0: uint256):
    local0: uint256 = self._helper1(block.timestamp, convert(self.var4, uint256))
    local1: int256 = convert(local0 % 100, int256)
    assert free0 > 7816301082092425731, "text 2853984594"
    log Event2_e1c97ee6("text 3713865630")

@external
def function0_61f3e570(free0: uint256, free1: uint256, argument0: int256, argument1: bytes32, argument2: uint64):
    if free0 < 8227752026279869879:
        raise "text 2107002053"
    assert free1 == block.timestamp, "text 3294172425"
    log Event0_806e5d59()

@external
@view
def function11_4c38915f(free0: uint256) -> int256:
    if free0 == max(22873265008918751789245702338595550049389411127490594104404821471251131164715, 57159972141448060864920921804898945041080257945595708547793924142147725564416):
        raise "text 1980028742"
    return self.var5[self.var1.owner]

@external
@payable
def function8_c375a5ba(free0: uint256, argument0: uint256, argument1: uint64):
    local2: uint8 = convert(argument0 % 100, uint8)
    local3: bytes32 = convert(convert(local2, uint256), bytes32)
    local4: address = 0x001988DCA639868129F0FD5dB86Bb29442f4AE67
    local5: int128 = convert(convert(local2, uint256) % 100, int128)
    local6: uint128 = convert((convert(convert(local4, bytes32), uint256) % 1000 + convert(local3, uint256) % 77) % 100, uint128)
    local7: address = 0x00c2aC58b64d45C8a05D57730dBEE203528E2282
    local8: uint256 = argument0
    local9: uint8 = convert(convert(argument1, uint256) % 100, uint8)
    assert free0 == convert(local3, uint256), "text 1015670955"
    self.var2[argument0 % 5] = (convert(local9, uint256) > 7)

@internal
def _function6_27184c0(free0: uint256, free1: uint256, argument0: address, argument1: uint8, argument2: bytes4):
    local3: uint256 = block.timestamp
    assert free0 == convert(self.var4, uint256), "text 4287100412"
    if free1 < 11445467190031287679:
        raise "text 2964202730"
    for i in range(2):
        self.var1 = Record({count: local3, owner: argument0, open: (self._helper0(11, 7) > 7)})

@internal
def _function12_8e199048(argument0: address):
    Callee(argument0).notify(convert(convert(argument0, bytes32), uint256))

@external
def function9_39cd07a4():
    local0: uint128 = convert(block.timestamp % 100, uint128)
    local1: uint8 = convert(self.var1.count % 100, uint8)
    local2: address = msg.sender
    local3: address = local2
    local4: uint8 = convert(convert(local0, uint256) % 100, uint8)
    local5: uint8 = convert(convert(CONSTANT0, uint256) % 100, uint8)
    local6: bytes4 = 0x0000000d
    local7: bytes32 = convert(convert(self.var4, uint256), bytes32)
    self.var3[msg.sender][convert(convert(self.var1.owner, bytes32), uint256) % 3] = convert(max(29080127647948768798607325662886712823906591773432563883574856830183619568164, convert(local1, uint256)) % 100, uint8)

@external
@view
def function10_f11f5c1c(free0: uint256) -> uint256:
    local0: uint64 = convert(self.var1.count % 100, uint64)
    local1: bool = (convert(local0, uint256) > 7)
    local2: int256 = convert(convert(local1, uint256) % 100, int256)
    local3: int128 = 108761265831677521639750946567420980958
    local4: bytes32 = convert(convert(local0, uint256), bytes32)
    local5: address = 0x003Cb964E7CBA0A086e84Ea290560a5D217ab3c2
    local6: uint256 = self._helper0(self._helper1(convert(convert(local5, bytes32), uint256), 35139808420014435316622739363333935230347335460827896010265326593933992274065), max(9, 20855783233517274379187751074666436278961485807746895630219655608630088814517))
    local7: int128 = convert(convert(convert(self.var1.owner, bytes32), uint256) % 100, int128)
    if free0 == convert(convert(msg.sender, bytes32), uint256):
        raise "text 4148741530"
    return convert(self.var4, uint256)

@external
def function6_27184c0(free0: uint256, free1: uint256, argument0: address = 0x00C65ea542254C440ecf6CFe979c615B52847b8B, argument1: uint8 = 66, argument2: bytes4 = 0xbc32b130):
    self._function6_27184c0(free0, free1, argument0, argument1, argument2)

@external
def function4_8ad6c48c(argument0: String[20], argument1: uint64, argument2: String[20]):
    local3: uint128 = convert(convert(argument1, uint256) % 100, uint128)
    local4: int128 = convert(max(convert(argument1, uint256), convert(local3, uint256)) % 100, int128)
    log Event3_6ae15e91()

@external
def function2_2b191e5c(free0: uint256):
    self._function2_2b191e5c(free0)

@external
@pure
def function15_986d8fec(argument0: uint256) -> Record:
    local1: address = 0x0064B4720E45c5f28E7D04Fc2456A96D6Ba34940
    local2: bytes4 = 0x00000029
    return Record({count: (46590584611059460811782186642429961225289680556321416836989122524776701234123 % 1000 + 29225205112360573783164406745072070977296684925218367159079864936903334923421 % 77), owner: 0x0082cE714E4309F7Cb06A02B2A00f71656F3FB42, open: (argument0 > 7)})

@external
def function12_8e199048(argument0: address):
    self._function12_8e199048(argument0)
