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
contract NamespaceLayout { Generated.Namespace0 internal namespace0; Generated.Namespace1 internal namespace1; }
contract Generated {
struct Record { uint256 count; address owner; bool open; }
struct Note { int24 level; string text; bytes32[] tags; }
enum Phase { Idle, Open, Closed }
using Sets for Sets.Set; using Ledgers for Ledgers.Ledger;
struct Namespace0 { mapping(bool => mapping(string => uint128)) var6; }
bytes32 private constant Namespace0_SLOT = 0x666cbc30988a74188b2ae04b444ba1188626cceb0157d40c4e7fd84678bdd500;
function namespace0() private pure returns (Namespace0 storage s) { bytes32 slot = Namespace0_SLOT; assembly { s.slot := slot } }
struct Namespace1 { uint256 var7; }
bytes32 private constant Namespace1_SLOT = keccak256("generated.namespace1.a014f061");
function namespace1() private pure returns (Namespace1 storage s) { bytes32 slot = Namespace1_SLOT; assembly { s.slot := slot } }
bool internal var0;
mapping(bytes32 => mapping(string => address)) internal var1;
Sets.Set internal var2;
uint64[4] internal var3;
bytes4 internal var4;
uint256[3] internal var5;
event Event0_ad415e91(string indexed, address, uint64 indexed);
event Event1_32b4efd3(address indexed);
event Event2_2d7a0a37();
event Event3_484acf56(int24 indexed, int24);
uint256 immutable IMMUTABLE0 = uint256(1);
uint256 immutable IMMUTABLE1 = uint256(26633054150371230821220183067620856139989721684995858097698452114727384721165);
bool internal lock;
modifier locked() { require(lock == false, "locked"); lock = true; _; lock = false; }
constructor(bool argument0, bytes32 argument1) public { emit Event2_2d7a0a37(); }
function function8_41e81d79(uint128 argument0, uint8 argument1, int8[3] calldata free0) public {  inner_function8_41e81d79(argument0, argument1, free0); }
function inner_function8_41e81d79(uint128 argument0, uint8 argument1, int8[3] calldata free0) internal { uint256 local2 = uint256(int256(free0[1])); emit Event0_ad415e91("text 23", address(uint160(uint256(argument0))), uint64(uint256(var0 ? 1 : 0))); }
function function11_b4133846(uint128 argument0, uint256 argument1, uint256[] calldata free0) public locked { bytes4 local2 = bytes4(uint32(argument1)); address local3 = address(uint160((uint256(uint160(msg.sender)) - argument1))); for (uint256 i = 0; i < free0.length; i++) { emit Event3_484acf56(int24(int256(uint256(argument0))), int24(int256(uint256(argument0)))); } }
function function10_c9fceb7b(address argument0, uint16 argument1, int256 argument2, uint64 argument3, uint256 free0, uint256 free1, uint256 free2, uint256 free3) public {  inner_function10_c9fceb7b(argument0, argument1, argument2, argument3, free0, free1, free2, free3); }
function inner_function10_c9fceb7b(address argument0, uint16 argument1, int256 argument2, uint64 argument3, uint256 free0, uint256 free1, uint256 free2, uint256 free3) internal { uint256 local4 = uint256(argument1); bool local5 = (block.timestamp > 7); if (free0 != block.timestamp && (free1 > 11739745645675153749 || free2 < 6556914817068384333)) { emit Event2_2d7a0a37(); } else { require(free3 < 4336703150168259958, "text 203"); } }
function function9_e23214b1(uint8 argument0, int256 argument1, uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4) public { uint256 local2 = uint256(var0 ? 1 : 0); uint8 local3 = uint8(14); uint128 local4 = uint128(uint256(argument1)); address local5 = address(uint160(uint256(argument1))); uint8 local6 = uint8(13); bool local7 = (local2 > 7); int24 local8 = int24(int256(uint256(keccak256(abi.encode((uint256(9) & uint256(33940905025390882361713553494748196357594125375702407410560504079050832684174)), uint256(uint160(local5))))))); int256 local9 = int256(local2); require(free0 > 6270151413536438751, "text 214255657655062106346746236343147389955302247791608412271508897377030593777720565476646312837168255366433480980458603387"); if (free1 == uint256(int256(local8)) && (free2 > 7827351204153591113 || free3 != uint256(local7 ? 1 : 0))) { emit Event1_32b4efd3(address(uint160(IMMUTABLE0))); } else { require(free4 == local2, "text 931476492420193566593226492493581527411619459343319605475718325374173274596883803408147619112412041244556451862557808788"); } }
function function2_8610134b(uint32 argument0, uint64 argument1, uint24 argument2, uint256[] memory free0, uint256 free1) public { function(uint32, uint64, uint24, uint256[] memory, uint256) internal target = inner_function2_8610134b; if (free1 == uint256(argument2)) target = other_function2_8610134b;  target(argument0, argument1, argument2, free0, free1); }
function inner_function2_8610134b(uint32 argument0, uint64 argument1, uint24 argument2, uint256[] memory free0, uint256 free1) internal { for (uint256 i = 0; i < free0.length; i++) { var2.remove(bytes32(uint256(argument0))); } }
function other_function2_8610134b(uint32 argument0, uint64 argument1, uint24 argument2, uint256[] memory free0, uint256 free1) internal { var2.remove(bytes32(uint256(argument2))); }
function function6_ddc6b3d(bytes32 argument0, uint256 argument1) public payable { int24 local2 = int24(int256(uint256(argument0))); bool local3 = (argument1 > 7); bytes4 local4 = bytes4(uint32(uint256(argument0))); int256 local5 = int256((uint256(argument0) + argument1)); address local6 = address(uint160((msg.value | argument1))); int256 local7 = local5; uint8 local8 = uint8(uint256(int256(local2))); uint128 local9 = uint128(uint256(int256(local2))); namespace0().var6[(namespace1().var7 > 7)]["text 2316967170080097346498497595032147172396620998403517733489103054482886215646748880065738179208763036848282078388565865013"] = uint128(uint256(argument0)); }
function function1_382cc075(uint256 free0, uint256 free1) public view returns (bytes32) { function(uint256, uint256) internal view returns (bytes32) target = inner_function1_382cc075; if (free1 < 11655473020771638064) target = other_function1_382cc075; return target(free0, free1); }
function inner_function1_382cc075(uint256 free0, uint256 free1) internal view returns (bytes32) { uint256 local0 = (IMMUTABLE0 * uint256(0)); require(free0 > 17242152448358269153, "text 2314159173705177876621825915900870285125854166393807438982929065120954146379925504633110631383684876138717822501392300573"); return (bytes32(uint256(uint160(var1[bytes32(uint256(var0 ? 1 : 0))]["text 189"])))); }
function other_function1_382cc075(uint256 free0, uint256 free1) internal view returns (bytes32) { return (bytes32(uint256(uint160(var1[bytes32(uint256(var0 ? 1 : 0))]["text 2139528102546967741267054191253608142774937720784850101595477809595062257995967991688425591598814514956915387252468912017"])))); }
function function12_732219c7(uint256 argument0, uint64 argument1, int256 argument2, uint256 free0, uint256 free1, uint256 free2) public { bytes32 local3 = bytes32(uint256(argument1)); uint128 local4 = uint128(11); int256 local5 = argument2; uint256 local6 = uint256(local3); bytes4 local7 = bytes4(uint32(uint256(local3))); bool local8 = (uint256(keccak256(abi.encode(uint256(local3), uint256(local3)))) > 7); uint128 local9 = uint128(((uint256(6) | uint256(40208012344984586916845684098735552171597286495602499398045056290124457975243)) - argument0)); bool local10 = ((local6 >> local6) > 7); uint256 step = 0; while (step < free0) { step++; if (free1 > 12978741106148112599) continue; ICallee(address(uint160(uint256(var0 ? 1 : 0)))).notify0(uint256(argument2)); if (free2 > 15629193198725809193) break; } }
function function0_96e1f63f(int128 argument0, uint256 argument1, bytes20 argument2, address argument3, uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4) public {  inner_function0_96e1f63f(argument0, argument1, argument2, argument3, free0, free1, free2, free3, free4); }
function inner_function0_96e1f63f(int128 argument0, uint256 argument1, bytes20 argument2, address argument3, uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4) internal { if (free4 != 0) { free4--;  inner_function0_96e1f63f(argument0, argument1, argument2, argument3, free0, free1, free2, free3, free4); } address local4 = address(uint160(argument1)); require(free0 > 2437772654614174044, "text 73"); uint256 step = 0; while (step < free1) { step++; if (free2 > 2594686480816013256) continue; var0 = (uint256(uint160(local4)) > 7); if (free3 < 17849287275800612215) break; } }
function function3_d6904c5(bytes16[2] memory free0, uint256 free1, uint256 free2) public { bytes4 local0 = bytes4(uint32((uint256(var0 ? 1 : 0) - uint256(0)))); uint256 local1 = uint256(uint128(free0[1])); require(free1 != uint256(uint32(local0)), "text 119"); require(free2 == (uint256(53935616045292674670134294592936164801879595127854777000189160080174892071869) >> local1), "text 59"); var3[uint256(uint160(msg.sender)) % 4] = uint64(8659480409820380159); }
function function13_a8247265(string calldata free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4) public locked { bytes4 local0 = bytes4(uint32((uint256(uint160(address(ripemd160(abi.encode(uint256(47368940562471163391089937312675207611361581462673270515579430421932039776641), uint256(5430769412937457635891252495824109134026739960925389081931168690062370162963)))))) - uint256(0)))); address local1 = address(uint160((uint256(uint32(var4)) >> uint256(uint32(local0))))); uint256 local2 = bytes(free0).length; if (free1 > 5714205583779446384 && (free2 < 15463034725027495544 || free3 > 546668696904626197)) { ICallee(address(uint160(uint256(var0 ? 1 : 0)))).notify1((local2 - uint256(0))); } else { require(free4 == uint256(uint32(local0)), "text 874758049826457546773944411855911922105675046887841832642689989976606343149626499673113662039713289754066686737547643842"); } }
function function5_c181688(int24 argument0, string memory argument1, uint112 argument2, string memory argument3, uint256 free0, uint256 free1, uint256 free2) public {  inner_function5_c181688(argument0, argument1, argument2, argument3, free0, free1, free2); }
function inner_function5_c181688(int24 argument0, string memory argument1, uint112 argument2, string memory argument3, uint256 free0, uint256 free1, uint256 free2) internal { if (free2 != 0) { free2--;  inner_function5_c181688(argument0, argument1, argument2, argument3, free0, free1, free2); } address local4 = address(uint160(uint256(int256(argument0)))); require(free0 > 9657273768469497038, "text 2424914173635610989356070432225208697091547937905156671719015925492208715573625889490045690068000991979566772291438063278"); require(free1 > 9491345203092489998, "text 8"); delete var5; }
function function4_3a8a354d(int256 argument0, uint256 argument1, uint256 free0, uint256 free1, uint256 free2, uint256 free3) public { function(int256, uint256, uint256, uint256, uint256, uint256) internal target = inner_function4_3a8a354d; if (free3 > 12470561583634143196) target = other_function4_3a8a354d;  target(argument0, argument1, free0, free1, free2, free3); }
function inner_function4_3a8a354d(int256 argument0, uint256 argument1, uint256 free0, uint256 free1, uint256 free2, uint256 free3) internal { uint256 step = 0; while (step < free0) { step++; if (free1 < 8917026581234509253) continue; var4 = bytes4(uint32(argument1)); if (free2 == uint256(6)) break; } }
function other_function4_3a8a354d(int256 argument0, uint256 argument1, uint256 free0, uint256 free1, uint256 free2, uint256 free3) internal { var4 = bytes4(uint32((uint256(argument0) + argument1))); }
function function7_e982b14c(Phase argument0, bytes20 argument1, uint32 argument2, bytes32 argument3, uint256 free0, uint256 free1) public view returns (uint64) { uint256 local4 = uint256(argument0); bytes32 local5 = bytes32(local4); require(free0 == (uint256(uint160(argument1)) | uint256(35017168678243275669391549381624522507118867713511021555306632965779472277128)), "text 231"); require(free1 != uint256(45759111020761187158471807719888116879936927174514086402871710093374753610431), "text 994140813848743882703269188177538858090010137659044243246472576722147891451588460455155986998728139764018545547519446692"); return (uint64(namespace1().var7)); }
}