pragma solidity >=0.4.22;
interface ICallee {
function notify0(uint256) external; function notify1(uint256) external;
function peek() external view returns (uint256);
}
library Sets {
struct Set { bytes32[] items; mapping(bytes32 => uint256) places; }
function add(Set storage set, bytes32 item) internal {
if (set.places[item] != 0) return;
set.items.push(item); set.places[item] = set.items.length;
}
function remove(Set storage set, bytes32 item) internal {
uint256 place = set.places[item]; if (place == 0) return;
bytes32 last = set.items[set.items.length - 1];
set.items[place - 1] = last; set.places[last] = place; delete set.places[item];
}
function rank(Set storage set, bytes32 item) internal view returns (uint256) {
return set.items.length - set.places[item];
}
}
library Ledgers {
struct Ledger { mapping(address => uint256) balances; }
function move(Ledger storage ledger, address to, uint256 amount) internal {
ledger.balances[msg.sender] -= amount; ledger.balances[to] += amount;
}
}
contract NamespaceLayout { Generated.Namespace0 internal namespace0; }
contract Generated {
struct Record { uint256 count; address owner; bool open; }
struct Note { int24 level; string text; bytes32[] tags; }
enum Phase { Idle, Open, Closed }
using Sets for Sets.Set; using Ledgers for Ledgers.Ledger;
struct Namespace0 { mapping(bool => mapping(bool => Sets.Set)) var8; }
bytes32 private constant Namespace0_SLOT = keccak256("generated.namespace0.477e4368");
function namespace0() private pure returns (Namespace0 storage s) { bytes32 slot = Namespace0_SLOT; assembly { s.slot := slot } }
Ledgers.Ledger internal var0;
mapping(bool => uint256) internal var1;
mapping(bool => uint128[3]) internal var2;
int24 internal var3;
Record internal var4;
string internal var5;
mapping(bool => address) internal var6;
mapping(bool => mapping(bool => int256[])) public var7;
event Event0_86d35ede(bytes32);
event Event1_b139accc(uint128, bool, uint128 indexed, int256);
error Error0_2c88c0a8(int256, string, bytes4);
error Error1_e41ab32b(int24);
error Error2_63f92376(uint8, string, address);
bytes32 constant CONSTANT0 = bytes32(uint256(9));
uint256 immutable IMMUTABLE0 = uint256(2);
address immutable IMMUTABLE1 = address(uint160(1351871918179692007284107745207190911151020119));
bool internal lock;
modifier locked() { require(lock == false, "locked"); lock = true; _; lock = false; }
constructor(uint256 argument0, address argument1, int24 argument2) public { emit Event1_b139accc(uint128(uint256(CONSTANT0)), ((argument0 - argument0) > 7), uint128((uint256(int256(argument2)) - argument0)), int256(uint256(int256(argument2)))); }
receive() external payable { emit Event0_86d35ede(bytes32(uint256(uint160(msg.sender)))); }
function function8_7c8d705b(uint256 argument0, address argument1, Record memory free0) public { uint8 local2 = uint8(uint256(keccak256(abi.encode(uint256(uint160(argument1)), uint256(uint160(argument1)))))); uint256 local3 = free0.count; namespace0().var8[(block.timestamp > 7)][((var4.open ? 7 : var4.count ^ uint256(uint160(var4.owner))) > 7)].remove(bytes32(argument0)); }
function function1_17a67907(uint256 argument0, int128 argument1, uint256 argument2, uint256 free0) public view returns (uint64) { function(uint256, int128, uint256, uint256) internal view returns (uint64) target = inner_function1_17a67907; if (free0 != uint256(int256(argument1))) target = other_function1_17a67907; return target(argument0, argument1, argument2, free0); }
function inner_function1_17a67907(uint256 argument0, int128 argument1, uint256 argument2, uint256 free0) internal view returns (uint64) { return (uint64(var1[(argument2 > 7)])); }
function other_function1_17a67907(uint256 argument0, int128 argument1, uint256 argument2, uint256 free0) internal view returns (uint64) { return (uint64(var1[(argument2 > 7)])); }
function function10_8530f4e9(Record[] memory free0) public locked {  inner_function10_8530f4e9(free0); }
function inner_function10_8530f4e9(Record[] memory free0) internal { bytes4 local0 = bytes4(uint32((uint256(keccak256(abi.encode(uint256(10), uint256(16032793522860968035402239944364222658274737872451519428509207406083402353307)))) >> bytes(var5).length))); uint256 local1 = free0.length; emit Event1_b139accc(uint128(uint256(uint32(local0))), (uint256(uint32(local0)) > 7), uint128(uint256(uint32(local0))), int256(uint256(int256(var3)))); }
function function7_216d9df7(uint160 argument0, bytes20 argument1, int24 argument2) public { uint256 local3 = uint256(argument0); uint256 local4 = (IMMUTABLE0 - uint256(0)); delete var7[(uint256(uint160(argument1)) > 7)][(uint256(argument0) > 7)]; }
function function15_88d5326f(address argument0, bool argument1, bytes32 argument2, bytes32 argument3, Note[] memory free0) public pure returns (uint256) { bytes32 local4 = bytes32((uint256(29094765390669073375287333217352687925062603450566724311611519613890482217941) ^ uint256(keccak256(abi.encode(uint256(1), uint256(argument2)))))); bool local5 = argument1; return (free0[uint256(uint160(argument0)) % 3].tags.length); }
function function9_3f34b2df(uint32 argument0, string calldata argument1) public locked { emit Event0_86d35ede(bytes32(uint256(argument0))); }
function function11_854d1a9f(int8 argument0, uint128 argument1, uint256 free0, uint256 free1, uint256 free2) public view {  inner_function11_854d1a9f(argument0, argument1, free0, free1, free2); }
function inner_function11_854d1a9f(int8 argument0, uint128 argument1, uint256 free0, uint256 free1, uint256 free2) internal view { bytes32 local2 = bytes32(var0.balances[address(uint160(uint256(argument1)))]); address local3 = address(uint160((uint256(40669420711321394330348500805616377822601792175245189967218395227567030376778) + uint256(0)))); uint256 step = 0; while (step < free0) { step++; if (free1 == var0.balances[address(uint160(uint256(argument1)))]) continue; if ((block.timestamp > 7)) revert Error0_2c88c0a8(int256(uint256(uint160(local3))), "text 217356323574250130893465860061259459766588934425768662207307991256648517532971865770064320811875811705260130419364057147", bytes4(uint32(uint256(uint160(IMMUTABLE1))))); if (free2 != uint256(argument1)) break; } }
function function6_3362006d(uint256 free0, uint256 free1) public view returns (int8, uint64) { return inner_function6_3362006d(free0, free1); }
function inner_function6_3362006d(uint256 free0, uint256 free1) internal view returns (int8, uint64) { int256 local0 = int256(uint256(uint160(msg.sender))); if (free0 > 1888163581779497771) revert Error0_2c88c0a8(int256((uint256(8) & uint256(32189862651825898921183911883711571368540844554196083462556719140089645049486))), "text 193", bytes4(uint32(uint256(local0)))); if (free1 < 5160923258412909698) revert Error0_2c88c0a8(local0, "text 14", bytes4(uint32(uint256(local0)))); return (int8(int256(uint256(uint160(var6[(var0.balances[address(uint160(bytes(var5).length))] > 7)])))), uint64(uint256(CONSTANT0))); }
function function4_fb2beded(bool argument0, bytes16 argument1, uint8 argument2, int24 argument3, Note calldata free0) public { uint256 local4 = free0.tags.length; var4 = Record(uint256(uint160(IMMUTABLE1)), address(uint160(uint256(int256(argument3)))), (uint256(int256(argument3)) > 7)); }
function function12_ccbc87b6(uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4, uint256 free5) public view { address local0 = address(uint160((IMMUTABLE0 ^ IMMUTABLE0))); uint128 local1 = uint128((var4.open ? 7 : var4.count ^ uint256(uint160(var4.owner)))); uint256 local2 = uint256(uint160(local0)); uint256 local3 = uint256(uint160(IMMUTABLE1)); int24 local4 = int24(13); address local5 = address(uint160((uint256(local1) + uint256(0)))); bytes4 local6 = bytes4(uint32(local3)); uint256 local7 = ((local2 >> uint256(int256(local4))) + uint256(0)); if (free0 != uint256(uint160(msg.sender))) revert Error1_e41ab32b(int24(int256(local3))); if (free1 == uint256(local1)) revert Error1_e41ab32b(int24(int256(local3))); if (free2 != uint256(CONSTANT0) && (free3 == uint256(uint160(IMMUTABLE1)) || free4 == uint256(local1))) { if ((uint256(int256(var3)) > 7)) revert Error1_e41ab32b(int24(int256((uint256(uint32(local6)) * uint256(0))))); } else { if (free5 != local2) revert Error0_2c88c0a8(int256(uint256(uint160(local5))), "text 1076456249011920148802013696841569648235256395823505008010445381703586501007775746256552279753642123615802269533400034626", bytes4(uint32(uint256(uint160(address(ripemd160(abi.encode(uint256(12), uint256(13398390679983932064192043248506650633153029648515892915778657447405658197848))))))))); } }
function function2_d0119eba(Record[] memory free0, uint256 free1) public locked {  inner_function2_d0119eba(free0, free1); }
function inner_function2_d0119eba(Record[] memory free0, uint256 free1) internal { if (free1 != 0) { free1--;  inner_function2_d0119eba(free0, free1); } uint256 local0 = free0.length; var2[(uint256(uint160(IMMUTABLE1)) > 7)][block.timestamp % 3] = uint128(local0); }
function function3_fb68f520(bytes4 argument0, uint256 argument1, address argument2, int128 argument3, bytes[2] memory free0, uint256 free1, uint256 free2) public {  inner_function3_fb68f520(argument0, argument1, argument2, argument3, free0, free1, free2); }
function inner_function3_fb68f520(bytes4 argument0, uint256 argument1, address argument2, int128 argument3, bytes[2] memory free0, uint256 free1, uint256 free2) internal { uint256 local4 = free0[1].length; if (free1 == var0.balances[address(uint160(uint256(int256(argument3))))]) revert Error2_63f92376(uint8((uint256(10) | local4)), "text 158", address(uint160((local4 * argument1)))); if (free2 == argument1) revert Error2_63f92376(uint8((uint256(42341971683350618146803772558678430060390565866447875011926272558858338840153) & uint256(32378931575340284251233627313988324218415032247353334405198174339207533691374))), "text 1222601613139037060881985612370988595292501022571736462512804114226665270408229057854845554543111559879027638929369005572", argument2); var3 = int24(6893520); }
function function5_1cf010ae(bytes4 argument0, uint256 free0, uint256 free1) public view returns (bytes4, string memory, bytes1) { require(free0 > 10591695639503506209, "text 189638034735572925881852509647294456860460238138832199376931400744380354237890207951161526799868936025007294313536926326"); if (free1 < 11913944011975589810) revert Error1_e41ab32b(int24(int256(uint256(uint32(argument0))))); return (bytes4(uint32((uint256(15) >> uint256(54816875522179171923734645277687245466718746137535392300636801442343448716730)))), var5, bytes1(uint8((uint256(CONSTANT0) ^ uint256(6))))); }
function function0_2f427d93(uint256 argument0, int256 argument1, uint256 free0) public payable {  inner_function0_2f427d93(argument0, argument1, free0); }
function inner_function0_2f427d93(uint256 argument0, int256 argument1, uint256 free0) internal { unchecked { int256 local2 = int256(55028610402275092750641141226219166883275973773032575498641517926684962263300); var0.move(address(uint160(argument0)), free0); } }
function function16_70744cab(bytes20 argument0, uint16 argument1, int8 argument2, bool argument3, bytes calldata free0, Note[] calldata free1, uint8 free2) public pure returns (uint8, string[] memory) { int256 local4 = int256(uint256(int256(argument2))); uint256 local5 = (uint256(3897120472579482967888400695007952598927012772494984286842030483045704418414) - uint256(0)); uint256 local6 = free0.length; string[] memory made1 = new string[](free2); for (uint256 at_made1 = 0; at_made1 < made1.length; at_made1++) { made1[at_made1] = "text 30"; } return (uint8(free1[uint256(argument3 ? 1 : 0) % 7].tags.length), made1); }
function function13_8d8bb2a6(uint112[2][] memory free0, uint256 free1, uint256 free2, uint8 free3) public view { bytes32 local0 = bytes32(IMMUTABLE0); uint256 local1 = free0.length; if (free1 == uint256(local0)) revert Error1_e41ab32b(int24(int256(local1))); if (free2 != (local1 & uint256(14))) revert Error2_63f92376(uint8(uint256(local0)), "text 203", address(uint160(local1))); for (uint256 i = 0; i < free3; i++) { if ((block.timestamp > 7)) revert Error2_63f92376(uint8(uint256(local0)), "text 903836154682116029209856071792973874525559541737416863900890728016438420940807877930261507164373173507653563140909602870", IMMUTABLE1); } }
function function14_e59c003b(bytes16 argument0, bytes32 argument1, Phase argument2, uint160 argument3, string memory free0) public { int24 local4 = int24(int256(uint256(argument1))); address local5 = address(uint160(uint256(uint128(argument0)))); uint256 local6 = bytes(free0).length; ICallee(address(uint160(uint256(argument3)))).notify1(block.timestamp); }
}