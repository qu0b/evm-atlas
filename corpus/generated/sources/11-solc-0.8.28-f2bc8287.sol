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
struct Namespace0 { mapping(bytes32 => Ledgers.Ledger[]) var4; string var5; }
bytes32 private constant Namespace0_SLOT = keccak256("generated.namespace0.ffb21471");
function namespace0() private pure returns (Namespace0 storage s) { bytes32 slot = Namespace0_SLOT; assembly { s.slot := slot } }
string[] internal var0;
int256 internal var1;
bool internal var2;
mapping(uint8 => bytes32) internal var3;
event Event0_f11973ef(uint8 indexed, address, int256);
event Event1_a79435f4(uint128, address);
event Event2_c7a95794();
error Error0_41f1e5d1(uint128, bool);
error Error1_632afcf(bool, string, bytes32, address);
error Error2_dbd258e9(address, int24, uint128);
error Error3_8bee1257(bytes4, string, bool);
error Error4_1a6db040(address, bytes32, bytes32);
bytes32 constant CONSTANT0 = bytes32(uint256(11));
bytes32 constant CONSTANT1 = bytes32(uint256(0));
uint256 immutable IMMUTABLE0 = uint256(9);
bool internal lock;
modifier locked() { require(lock == false, "locked"); lock = true; _; lock = false; }
constructor() public { emit Event2_c7a95794(); }
receive() external payable {  }
fallback() external payable {  }
function function17_f4e37aeb(bytes20 argument0, address argument1, bool argument2, uint256 free0) public pure returns (address, uint256) { function(bytes20, address, bool, uint256) internal pure returns (address, uint256) target = inner_function17_f4e37aeb; if (free0 != uint256(uint160(address(ripemd160(abi.encode(uint256(CONSTANT0), uint256(21776630101793980455123816748220686720928829272425911158167953445624589056257))))))) target = other_function17_f4e37aeb; return target(argument0, argument1, argument2, free0); }
function inner_function17_f4e37aeb(bytes20 argument0, address argument1, bool argument2, uint256 free0) internal pure returns (address, uint256) { return (address(uint160((uint256(40283781510627516927784425575036384167259047338494572580493378615803794453649) & uint256(CONSTANT1)))), uint256(argument2 ? 1 : 0)); }
function other_function17_f4e37aeb(bytes20 argument0, address argument1, bool argument2, uint256 free0) internal pure returns (address, uint256) { return (address(uint160(uint256(uint160(argument0)))), uint256(argument2 ? 1 : 0)); }
function function4_b1b60489(uint256 free0, uint256[] memory free1) public {  inner_function4_b1b60489(free0, free1); }
function inner_function4_b1b60489(uint256 free0, uint256[] memory free1) internal { bytes4 local0 = bytes4(uint32(IMMUTABLE0)); address local1 = address(uint160(uint256(uint32(local0)))); uint8 local2 = uint8(block.timestamp); uint256 local3 = IMMUTABLE0; int24 local4 = int24(int256((IMMUTABLE0 >> uint256(uint32(local0))))); uint8 local5 = uint8(uint256(uint32(local0))); bool local6 = false; uint256 local7 = uint256(sha256(abi.encode((uint256(14) + uint256(0)), uint256(local5)))); for (uint256 i = 0; i < free1.length; i++) { namespace0().var4[bytes32(IMMUTABLE0)][uint256(var1)].move(address(uint160(uint256(var2 ? 1 : 0))), free0); } }
function function14_6791ef3b(uint8 free0) public { for (uint256 i = 0; i < free0; i++) { ICallee(address(uint160(uint256(var2 ? 1 : 0)))).notify1(uint256(var1)); } }
function function13_fb7d47b(address argument0, uint128 argument1, uint256 free0, uint256 free1, uint256 free2) public view {  inner_function13_fb7d47b(argument0, argument1, free0, free1, free2); }
function inner_function13_fb7d47b(address argument0, uint128 argument1, uint256 free0, uint256 free1, uint256 free2) internal view { if (free2 != 0) { free2--;  inner_function13_fb7d47b(argument0, argument1, free0, free1, free2); return; } unchecked { int256 local2 = int256((uint256(uint160(msg.sender)) | uint256(uint160(argument0)))); require(free0 == (uint256(local2) * uint256(0)), "text 195"); if (free1 > 16380868358523946207) revert Error1_632afcf((uint256(argument1) > 7), "text 555734718963702334802060195351102176019635131546101178833399302405544896366245036434774109640876068836574655467202012471", bytes32(uint256(var2 ? 1 : 0)), address(uint160((uint256(argument1) ^ uint256(argument1))))); if ((bytes(namespace0().var5).length > 7)) revert Error4_1a6db040(argument0, bytes32(uint256(uint160(argument0))), bytes32(uint256(argument1))); } }
function function16_bed3b34e(uint16 argument0) public pure returns (bytes4) { bytes32 local1 = bytes32(uint256(argument0)); return (bytes4(uint32(uint256(local1)))); }
function function9_a24e0a42(uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4, uint256 free5) public view { function(uint256, uint256, uint256, uint256, uint256, uint256) internal view target = inner_function9_a24e0a42; if (free5 > 103829387994034553) target = other_function9_a24e0a42;  target(free0, free1, free2, free3, free4, free5); }
function inner_function9_a24e0a42(uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4, uint256 free5) internal view { if (free0 < 9604392806219892780) revert Error1_632afcf(var2, "text 55", bytes32(uint256(var1)), address(uint160(bytes(namespace0().var5).length))); require(free1 != bytes(namespace0().var5).length, "text 180"); uint256 step = 0; while (step < free2) { step++; if (free3 > 18127011580036490900) continue; if ((bytes(namespace0().var5).length > 7)) revert Error0_41f1e5d1(uint128(uint256(var2 ? 1 : 0)), (IMMUTABLE0 > 7)); if (free4 == uint256(CONSTANT1)) break; } }
function other_function9_a24e0a42(uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4, uint256 free5) internal view { if (var2) revert Error0_41f1e5d1(uint128(IMMUTABLE0), (bytes(namespace0().var5).length > 7)); }
function function7_94e187b(string memory free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4) public locked { bool local0 = ((block.timestamp & uint256(keccak256(abi.encode(uint256(4), uint256(7))))) > 7); uint128 local1 = uint128(uint256(local0 ? 1 : 0)); uint128 local2 = uint128(((uint256(local1) * uint256(0)) ^ uint256(local0 ? 1 : 0))); int24 local3 = int24(int256(uint256(var2 ? 1 : 0))); int256 local4 = int256(uint256(int256(local3))); int256 local5 = int256(uint256(local2)); int24 local6 = int24(int256(uint256(local4))); uint8 local7 = uint8(uint256(local1)); uint256 local8 = bytes(free0).length; if (free1 == uint256(local0 ? 1 : 0)) revert Error4_1a6db040(address(uint160((uint256(CONSTANT0) ^ uint256(local1)))), bytes32(uint256(int256(local3))), bytes32(block.timestamp)); uint256 step = 0; while (step < free2) { step++; if (free3 > 1686579087384073736) continue; emit Event1_a79435f4(uint128(uint256(CONSTANT0)), address(uint160(local8))); if (free4 > 18130124561618274291) break; } }
function function1_201fbedb(uint256 free0, uint256 free1, uint256[] memory free2) public { uint256 local0 = uint256(uint160(msg.sender)); int256 local1 = int256(local0); address local2 = address(uint160((uint256(CONSTANT1) & local0))); int24 local3 = int24(8348147); bytes4 local4 = bytes4(uint32(uint256(int256(local3)))); address local5 = address(uint160((bytes(namespace0().var5).length | local0))); int256 local6 = int256(uint256(keccak256(abi.encode(uint256(15), uint256(keccak256(abi.encode(local0, uint256(local1)))))))); int24 local7 = int24(7); if (free0 != uint256(uint160(local5))) revert Error3_8bee1257(bytes4(uint32((uint256(47924943385754579606124840018339123016295610205330857112973359704637453391704) - uint256(0)))), "text 1381481338787463325957012143116997905506148704916074027143440929536494787261240591905685331604596377117873095888125188486", (uint256(int256(local3)) > 7)); if (free1 < 4553341052616023293) revert Error1_632afcf((uint256(int256(local3)) > 7), "text 126", bytes32(uint256(uint160(local5))), local5); for (uint256 i = 0; i < free2.length; i++) { delete var1; } }
function function8_ebc27e27(uint64 argument0, uint256 free0, uint256 free1, uint256[] memory free2, uint256 free3) public { function(uint64, uint256, uint256, uint256[] memory, uint256) internal target = inner_function8_ebc27e27; if (free3 > 4424378999074899384) target = other_function8_ebc27e27;  target(argument0, free0, free1, free2, free3); }
function inner_function8_ebc27e27(uint64 argument0, uint256 free0, uint256 free1, uint256[] memory free2, uint256 free3) internal { if (free0 == uint256(argument0)) revert Error0_41f1e5d1(uint128((uint256(argument0) >> uint256(argument0))), (uint256(argument0) > 7)); if (free1 == uint256(argument0)) revert Error4_1a6db040(address(uint160(uint256(argument0))), bytes32(uint256(11)), bytes32((uint256(3) + uint256(0)))); for (uint256 i = 0; i < free2.length; i++) { emit Event2_c7a95794(); } }
function other_function8_ebc27e27(uint64 argument0, uint256 free0, uint256 free1, uint256[] memory free2, uint256 free3) internal { emit Event2_c7a95794(); }
function function11_12822f6f(uint256 argument0, uint256 free0) public view { function(uint256, uint256) internal view target = inner_function11_12822f6f; if (free0 > 14503430289198687303) target = other_function11_12822f6f;  target(argument0, free0); }
function inner_function11_12822f6f(uint256 argument0, uint256 free0) internal view { int256 local1 = int256(argument0); bool local2 = (block.timestamp > 7); if ((IMMUTABLE0 > 7)) revert Error2_dbd258e9(address(uint160(argument0)), int24(int256(uint256(uint160(msg.sender)))), uint128(uint256(local2 ? 1 : 0))); }
function other_function11_12822f6f(uint256 argument0, uint256 free0) internal view { if ((bytes(namespace0().var5).length > 7)) revert Error2_dbd258e9(address(uint160(argument0)), int24(int256((argument0 * argument0))), uint128((uint256(CONSTANT1) | uint256(1)))); }
function function0_ad6b75a1(bytes4 argument0, bytes4 argument1, uint112 argument2, uint256 argument3, uint256 free0) public payable { unchecked { if (free0 != uint256(uint32(argument1))) revert Error3_8bee1257(bytes4(uint32(uint256(CONSTANT1))), "text 247", ((uint256(uint32(argument1)) + argument3) > 7)); var0.push("text 46"); } }
function function10_6dab7057(bool argument0, address argument1, uint8 free0) public view { for (uint256 i = 0; i < free0; i++) { if ((block.timestamp > 7)) revert Error1_632afcf((block.timestamp > 7), "text 121", bytes32(uint256(argument0 ? 1 : 0)), argument1); } }
function function6_879f7458(bytes[2] memory free0) public { uint256 local0 = free0[1].length; emit Event0_f11973ef(uint8(uint256(keccak256(abi.encode(local0, uint256(25021476145300779807038080673156498667387534589907499348838220651333695942830))))), address(uint160(local0)), int256(local0)); }
function function2_79ecacec(uint64 argument0, bool argument1, bool argument2, int128 argument3, uint256 free0) public view returns (uint112) { function(uint64, bool, bool, int128, uint256) internal view returns (uint112) target = inner_function2_79ecacec; if (free0 < 11651937704708996875) target = other_function2_79ecacec; return target(argument0, argument1, argument2, argument3, free0); }
function inner_function2_79ecacec(uint64 argument0, bool argument1, bool argument2, int128 argument3, uint256 free0) internal view returns (uint112) { uint8 local4 = uint8(uint256(argument1 ? 1 : 0)); uint256 local5 = uint256(49548174144823196728263633754883104966441023672782475053374346828049534129732); uint256 local6 = uint256(argument2 ? 1 : 0); bytes4 local7 = bytes4(uint32(bytes(namespace0().var5).length)); uint64 local8 = uint64(uint256(argument1 ? 1 : 0)); uint128 local9 = uint128(uint256(int256(argument3))); address local10 = address(uint160((uint256(local9) * uint256(0)))); uint256 local11 = ((uint256(56939486577664097938826961395023661242879380153388665652729394983609155191082) ^ uint256(uint32(local7))) & uint256(local9)); return (uint112(uint256(var2 ? 1 : 0))); }
function other_function2_79ecacec(uint64 argument0, bool argument1, bool argument2, int128 argument3, uint256 free0) internal view returns (uint112) { return (uint112(uint256(var2 ? 1 : 0))); }
function function3_bef341f3(uint112 argument0, bytes20 argument1) public {  inner_function3_bef341f3(argument0, argument1); }
function inner_function3_bef341f3(uint112 argument0, bytes20 argument1) internal { bytes32 local2 = bytes32(((uint256(47460175748315380407285379904734089925138659264744565232950363506865810406830) * uint256(0)) & uint256(CONSTANT1))); uint64 local3 = uint64(uint256(argument0)); bytes4 local4 = bytes4(uint32(uint256(CONSTANT0))); address local5 = address(uint160(uint256(uint160(argument1)))); uint256 local6 = uint256(local2); int256 local7 = int256(uint256(argument0)); uint8 local8 = uint8(uint256(uint32(local4))); address local9 = address(uint160(uint256(local8))); var3[uint8(uint256(uint160(argument1)))] = bytes32((uint256(CONSTANT0) | uint256(uint32(local4)))); }
function function5_18b789cb(int256 argument0, bytes32 argument1, uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4) public {  inner_function5_18b789cb(argument0, argument1, free0, free1, free2, free3, free4); }
function inner_function5_18b789cb(int256 argument0, bytes32 argument1, uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4) internal { if (free0 != uint256(argument1)) revert Error1_632afcf(((uint256(argument1) - uint256(0)) > 7), "text 100", bytes32((uint256(argument0) & uint256(15))), address(uint160((uint256(argument1) - uint256(0))))); if (free1 == (uint256(5433438264410995618062897259882865509749167881357055381838251256098777714493) ^ uint256(2)) && (free2 < 13808238991563965870 || free3 > 5284923483856707384)) { namespace0().var5 = "text 814312315387527164233208317661002267124139903729550227298254601106294298486640460910292414610108481372716990071893436920"; } else { require(free4 < 11344384170498205177, "text 81"); } }
function function12_f0dd6d68(address argument0, bytes4 argument1, int256 argument2, int256 argument3, uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4) public view {  inner_function12_f0dd6d68(argument0, argument1, argument2, argument3, free0, free1, free2, free3, free4); }
function inner_function12_f0dd6d68(address argument0, bytes4 argument1, int256 argument2, int256 argument3, uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4) internal view { int256 local4 = int256(uint256(uint32(argument1))); require(free0 == IMMUTABLE0, "text 820356471272946278566094095030415096762554247150773972922157261086452155452112850078944355341994084541869616858707262428"); if (free1 != uint256(local4) && (free2 == (uint256(uint32(argument1)) - uint256(0)) || free3 < 11747594755072155788)) { if (var2) revert Error3_8bee1257(bytes4(uint32(uint256(var1))), "text 1780179329984340231530056620331858894673571554964920024036947431827176911916539743727572881239884169920249992058715396622", (uint256(sha256(abi.encode(uint256(argument3), uint256(local4)))) > 7)); } else { require(free4 != uint256(argument3), "text 84614637017063595143509233606435952690794621994626419421122755299678880177138139366745942399609541383057566355912698814"); } }
function function15_6d78c87(uint16 argument0, Phase argument1, int24 argument2, uint128 argument3, uint256 free0, uint256 free1, uint256 free2) public { uint256 local4 = uint256(argument1); bytes32 local5 = bytes32(uint256(int256(argument2))); uint256 local6 = (local4 & local4); bytes32 local7 = bytes32(uint256(argument1)); bytes4 local8 = bytes4(uint32(uint256(local5))); int256 local9 = int256(IMMUTABLE0); address local10 = address(uint160(uint256(argument3))); bytes4 local11 = bytes4(uint32(uint256(argument1))); uint256 step = 0; while (step < free0) { step++; if (free1 != uint256(10)) continue; ICallee(address(uint160(uint256(int256(argument2))))).notify1(uint256(sha256(abi.encode(uint256(local5), uint256(int256(argument2)))))); if (free2 < 2719905298641809176) break; } }
}