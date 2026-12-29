interface Callee:
    def notify(x: uint256): nonpayable
    def owner() -> address: view

event Event0_2f643541:
    field0: indexed(uint256)
    field1: indexed(bytes32)
    field2: indexed(int128)

struct Record:
    count: uint256
    owner: address
    open: bool

var0: HashMap[uint256, HashMap[uint256, Record]]

var1: uint256

var2: bytes32[5]

var3: public(HashMap[bool, address[5]])

var4: public(HashMap[String[20], uint256[1000000000]])

var5: Record

var6: int128

var7: Record[3]

result0: public(int128)

result1: public(bytes32)

result2: public(address)

result3: public(uint256)

result4: public(int128)

result5: public(uint256)

result6: public(HashMap[address, uint256])

@internal
@view
def _function6_7414e410(free0: uint256, free1: uint256, free2: uint256, free3: uint256) -> (int128, uint256, int128[3]):
    local0: uint256 = max(self.var1, (free0 % 2**160))
    assert free1 < 4385848526379699590, "text 3256362282"
    assert free2 == local0, "text 2191751902"
    return self.var6, (free3 % 2**64), [-convert(block.timestamp, int128), convert(local0 % 100, int128), convert(local0 % 100, int128)]

@internal
def _function21_16b0329f(free0: uint256, free1: uint256, argument0: address):
    local1: int128 = convert((min(15, convert(convert(argument0, bytes32), uint256)) % 1000 + 2 % 77) % 100, int128)
    local2: int128 = convert(convert(convert(self.var5.owner, bytes32), uint256) % 100, int128)
    local3: bytes32 = 0x0000000000000000000000000000000000000000000000000000000000000045
    local4: bytes32 = convert(max(convert(convert(argument0, bytes32), uint256), (free0 % 2**160)), bytes32)
    local5: bytes32 = convert(self.var1, bytes32)
    local6: int128 = convert(convert(local5, uint256) % 100, int128)
    local7: address = 0x002beb77A088Ca4ea91923df13e3d6dF592Ab0AA
    local8: uint256 = block.timestamp
    self.result3 = free1
    self.result4 = convert(free1, int128) + 1

@internal
def _function8_d184fd32(argument0: String[20], argument1: uint256, argument2: uint256, argument3: uint256):
    local4: uint256 = argument2
    for i in range(5):
        self.var7[argument3 % 3] = Record({count: (self.var1 % 2**160), owner: 0x00f20d9B14fe2d4155d0562ce6dC0ab709A01C6F, open: True})

@external
@pure
def function15_21d4396d(free0: uint256, free1: uint256, free2: uint256, argument0: bool, argument1: bytes32, argument2: int128) -> (address, address):
    local3: bool = (convert(argument1, uint256) > 7)
    local4: address = 0x00a42c5B9F3C684c6d70E614091B2f5d30634d3b
    local5: bytes32 = convert(max((free0 % 2**64), convert(local3, uint256)), bytes32)
    local6: uint256 = convert(argument1, uint256)
    local7: address = local4
    local8: uint256 = (free1 % 2**160)
    local9: uint256 = ((4 % 1000 + 4 % 77) % 1000 + convert(local3, uint256) % 77)
    local10: address = local7
    return local4, convert(keccak256(convert(free2, bytes32)), address)

@external
def function19_40ff256d(free0: uint256, free1: uint256):
    local0: uint256 = min((free0 % 2**8), convert(convert(msg.sender, bytes32), uint256))
    assert free1 != (self.var5.count % 2**64), "text 92296660"
    for n in range(7):
        self.result0 = n

@external
@pure
def function17_5467241(free0: uint256, argument0: int128) -> int128:
    return convert(free0, int128)

@external
@payable
def function3_f34f6ce1(free0: uint256, argument0: address, argument1: uint256, argument2: bytes32):
    local3: uint256 = convert(convert(argument0, bytes32), uint256)
    local4: uint256 = ((free0 % 2**8) % 1000 + (convert(argument2, uint256) % 1000 + convert(convert(argument0, bytes32), uint256) % 77) % 77)
    self.var2[convert(convert(argument0, bytes32), uint256) % 5] = convert(argument1, bytes32)

@external
def function21_16b0329f(free0: uint256, free1: uint256, argument0: address):
    self._function21_16b0329f(free0, free1, argument0)

@external
def function23_a3d52815(argument0: address, argument1: address, argument2: String[20]):
    for i in range(7):
        self.result5 = bitwise_xor(convert(convert(Callee(0x0022bBDA369C4aea37A80988123000D51794cFa0).owner(), bytes32), uint256), convert(convert(Callee(argument1).owner(), bytes32), uint256))

@external
@pure
def function18_97189ce0(free0: uint256, free1: uint256, argument0: uint256 = 14) -> int128:
    if free0 < 9878353321567037939:
        raise "text 2300764602"
    return -(convert(free1, int128) + convert(free1, int128))

@external
@view
def function6_7414e410(free0: uint256, free1: uint256, free2: uint256, free3: uint256) -> (int128, uint256, int128[3]):
    return self._function6_7414e410(free0, free1, free2, free3)

@external
def function0_3edb0008(free0: uint256, argument0: address = 0x00Da5f303F62d4528E8096F69B531E0b8D6D85ff, argument1: uint256 = 13704564339381582446676099475657407205816818496782368233676478392738979176244, argument2: String[20] = "text 3708962666"):
    local3: int128 = 67997288677890635574124478999331023624
    local4: int128 = convert(max(argument1, convert(convert(argument0, bytes32), uint256)) % 100, int128)
    if free0 > 17017845103236564920:
        raise "text 3491390648"
    log Event0_2f643541(convert(convert(argument0, bytes32), uint256), 0x0000000000000000000000000000000000000000000000000000000000000026, local4)

@external
@pure
def function16_616eafb5(free0: uint256, free1: uint256, free2: uint256, free3: uint256) -> (address, Record):
    return convert(keccak256(convert(free0, bytes32)), address), Record({count: (39923763907689474497275727789782864200295555477939122956526034614910309877710 % 1000 + (free1 % 2**8) % 77), owner: convert(keccak256(convert(free2, bytes32)), address), open: (min(15577207278921830397293914250827993428639489094553308228740944885157144177369, (free3 % 2**128)) > 7)})

@external
@pure
def function13_a0ffe8f0(free0: uint256, free1: uint256, free2: uint256, free3: uint256, argument0: int128, argument1: int128) -> uint256:
    local2: bool = (((0 % 1000 + 0 % 77) % 1000 + (free0 % 2**128) % 77) > 7)
    local3: bytes32 = convert(convert(local2, uint256), bytes32)
    local4: bool = (convert(local3, uint256) > 7)
    local5: address = 0x001704F0A1C9CD0EEf2Bd2c28bECc43aF09061CF
    local6: uint256 = max(convert(convert(local5, bytes32), uint256), max(2, 5))
    local7: address = 0x00Ab0b247c832B09E1233175E9D40AEc23230Abb
    local8: uint256 = (free1 % 2**160)
    local9: address = 0x00fCd1Eacd8fA3a14ed22a078588a5fbC7295248
    assert free2 == min(convert(local4, uint256), convert(convert(local5, bytes32), uint256)), "text 149745865"
    return (free3 % 2**8)

@external
def function20_181a198a(free0: uint256):
    for i in range(5):
        word: bytes32 = convert(free0, bytes32)
        self.result1 = word
        self.result2 = convert(word, address)

@external
@pure
def function12_c0a53e30(free0: uint256, free1: uint256, free2: uint256, free3: uint256) -> Record:
    local0: int128 = convert(min(max(49913516985744237796960511906678837854496309089249463011236914124983542804312, 53331168186213508618550459000072526651839083531739442392859326144777623491102), (free0 % 2**160)) % 100, int128)
    if free1 != (41609714921228156969363539261860055731378575058568713590091141354786896904220 % 1000 + 5 % 77):
        raise "text 3209320793"
    return Record({count: (free2 % 2**8), owner: 0x0088464Be8a1131AA2c870E47df9C297617E0012, open: ((38773664264665523756900247918912462558034308578527455052030758399530328037755 % 1000 + (free3 % 2**64) % 77) > 7)})

@external
@pure
def function14_73ef1f16(free0: uint256, free1: uint256, free2: uint256, argument0: uint256 = 9) -> uint256:
    local1: int128 = convert(max(min((free0 % 2**64), argument0), argument0) % 100, int128)
    local2: bool = (max(min(argument0, 7), argument0) > 7)
    assert free1 > 7663829710173960588, "text 2740975627"
    return (free2 % 2**128)

@external
def function10_71a8b3e6(free0: uint256, free1: uint256, argument0: uint256, argument1: address):
    local2: bool = (block.timestamp > 7)
    assert free0 > 3759342641022386868, "text 1927390289"
    if free1 != 1:
        raise "text 1767364567"
    for i in range(2):
        Callee(argument1).notify(7)

@external
def function5_cdee7768(free0: uint256):
    assert free0 != convert(convert(self.var5.owner, bytes32), uint256), "text 3903948022"
    self.var5 = Record({count: min(10, 13753836167299451652799493743598848376940455047904513814294903000331383678015), owner: msg.sender, open: (convert(convert(msg.sender, bytes32), uint256) > 7)})

@external
def function2_7f204e8d(free0: uint256, free1: uint256, argument0: int128, argument1: address, argument2: address, argument3: address):
    local4: int128 = convert(convert(convert(msg.sender, bytes32), uint256) % 100, int128)
    local5: int128 = 91753324407419102225501011862895371115
    assert free0 > 8366380331308570122, "text 1487535035"
    assert free1 > 16586079062001554461, "text 3293842744"
    for i in range(7):
        self.var1 = max(22499380205095726943762401007899648883273099139853045757370556757023092956052, 2)

@external
def function8_d184fd32(argument0: String[20], argument1: uint256, argument2: uint256, argument3: uint256):
    self._function8_d184fd32(argument0, argument1, argument2, argument3)

@external
def function24_4bb04bda(argument0: uint256, argument1: address = 0x008f2aF8cc36699234b1c189ebc0c0CbdF90c9C2, by_whom: address = msg.sender):
    for i in range(6):
        self.result6[by_whom] = 50868318659539384737825469986210388146543338640244102302408295736899636334994

@external
def function4_8f1e633(argument0: bool):
    local1: address = 0x00af13BF7521697Aa80615cbecbeA5c5eFdDa65b
    self.var3[(block.timestamp > 7)][convert(argument0, uint256) % 5] = 0x00Ec2f3908D3da808114Bf1750bd3C27e5ff34D3

@external
@pure
def function11_a39c2826(free0: uint256, argument0: address = 0x008864bfa5f26D809888af426c92e05C3d344717, argument1: address = 0x0070Df0Dd9F45a9810F640961343Cbfbd1920763, argument2: uint256 = 18091927481669310024871181823199228135107751551789101402067364396314455986783, argument3: address = 0x00790236ee7eB9c46693128bF7b8ae8Da302111d) -> int128:
    return -(convert(free0, int128) + convert(free0, int128))

@external
@view
def function1_205db768(free0: uint256, free1: uint256, free2: uint256) -> (uint256, uint256[4]):
    local0: int128 = convert(convert(convert(msg.sender, bytes32), uint256) % 100, int128)
    local1: uint256 = (self.var1 % 2**64)
    local2: uint256 = (free0 % 2**64)
    local3: bool = (max(7, min(local1, 12307008542091563641495967472954131782974403113882480885272022327978752313033)) > 7)
    local4: bool = local3
    local5: uint256 = local2
    local6: address = 0x00535382eCa5762527956f878963fA90233C7240
    local7: uint256 = convert(local3, uint256)
    assert free1 < 13551908790222037883, "text 3203834333"
    return max(max(self.var0[self.var1][self.var1].count, convert(convert(self.var0[self.var1][self.var1].owner, bytes32), uint256)), convert(self.var0[self.var1][self.var1].open, uint256)), [local1, convert(convert(local6, bytes32), uint256), max(convert(local4, uint256), 11), (free2 % 2**128)]
