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
struct Namespace0 { mapping(uint8 => Record) var5; }
bytes32 private constant Namespace0_SLOT = 0x7a80e321cdde2cf69c13c405c6c59c5f05018e30e83014586f045c6b4c15a600;
function namespace0() private pure returns (Namespace0 storage s) { bytes32 slot = Namespace0_SLOT; assembly { s.slot := slot } }
struct Namespace1 { bool var6; mapping(uint8 => string) var7; uint64[] var8; }
bytes32 private constant Namespace1_SLOT = 0x8a2e7b15d7de9c6fb557e1dd6546788fd97843a9b215e29f49bb1a5a1d757500;
function namespace1() private pure returns (Namespace1 storage s) { bytes32 slot = Namespace1_SLOT; assembly { s.slot := slot } }
mapping(bytes32 => uint8) internal var0;
mapping(address => uint256) internal var1;
mapping(uint256 => uint128) internal var2;
uint64 internal var3;
address internal var4;
event Event0_2d3c3ca7(uint64);
event Event1_cc3769b1(uint64, int256);
event Event2_7751d14d(bytes4 indexed);
event Event3_90af88dc(uint8, string);
error Error0_84572b9a();
error Error1_50b44d4d();
error Error2_3962c848();
error Error3_514b65aa(uint128, uint64, int256, bytes4);
bytes32 constant CONSTANT0 = bytes32(uint256(7584978145809714723919750013498768543536813717044993759440757651210465609354));
address immutable IMMUTABLE0 = address(uint160(3312593353182681058668602146835198991441062440));
uint256 immutable IMMUTABLE1 = uint256(15);
address immutable IMMUTABLE2 = address(uint160(5631982177984138752874381583228651105209043714));
uint256 internal lock;
modifier locked() { require(lock == 0, "locked"); lock = 1; _; lock = 0; }
constructor(string memory argument0) public { emit Event2_7751d14d(bytes4(uint32((uint256(9) - uint256(0))))); }
function function7_9eb8ab60(string memory argument0, uint256 free0, uint256 free1, uint256 free2) public { function(string memory, uint256, uint256, uint256) internal target = inner_function7_9eb8ab60; if (free2 > 5575911827104532650) target = other_function7_9eb8ab60;  target(argument0, free0, free1, free2); }
function inner_function7_9eb8ab60(string memory argument0, uint256 free0, uint256 free1, uint256 free2) internal { if (free0 < 4846388783667792108) revert Error1_50b44d4d(); try ICallee(address(uint160(IMMUTABLE1))).peek() returns (uint256) { namespace1().var7[uint8(block.timestamp)] = argument0; } catch { if (free1 < 18446223794884363461) revert Error3_514b65aa(uint128(12), uint64(uint256(uint160(var4))), int256(block.timestamp), bytes4(uint32(uint256(uint160(msg.sender))))); } }
function other_function7_9eb8ab60(string memory argument0, uint256 free0, uint256 free1, uint256 free2) internal { namespace1().var7[uint8(uint256(uint160(var4)))] = argument0; }
function function1_495ea150(uint256 argument0, uint160 argument1, uint256 free0) public locked { unchecked { int256 local2 = int256((argument0 ^ uint256(argument1))); if (free0 > 8131553714905297445) {  assembly { mstore(0x00, 0x8918a2c9) revert(0x1c, 0x04) } } var1[address(uint160(uint256(argument1)))] = uint256(argument1); } }
function function18_a1b6f7d0(uint128 argument0, uint8 argument1, uint160 argument2, address argument3, uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4) public locked { unchecked { uint64 local4 = uint64(uint256(argument1)); uint128 local5 = uint128((uint256(uint160(var4)) + uint256(0))); if (free0 == (uint256(local4) & uint256(argument0))) revert Error0_84572b9a(); if (free1 == uint256(local5)) {  assembly { mstore(0x00, 0x127adf99) revert(0x1c, 0x04) } } uint256 step = 0; while (step < free2) { step++; if (free3 < 5085163906325870331) continue; ICallee(address(uint160(uint256(argument0)))).notify1(IMMUTABLE1); if (free4 < 2205242713217526216) break; } } }
function function13_7ad52c8a(uint256[] memory free0, uint256 free1) public view { function(uint256[] memory, uint256) internal view target = inner_function13_7ad52c8a; if (free1 > 16729934519664379531) target = other_function13_7ad52c8a;  target(free0, free1); }
function inner_function13_7ad52c8a(uint256[] memory free0, uint256 free1) internal view { unchecked { int24 local0 = int24(int256(IMMUTABLE1)); bytes4 local1 = bytes4(uint32(uint256(int256(local0)))); int256 local2 = int256(12); bool local3 = (uint256(uint160(IMMUTABLE0)) > 7); uint128 local4 = uint128(uint256(int256(local0))); uint256 local5 = uint256(CONSTANT0); uint128 local6 = uint128((uint256(local4) | (uint256(uint32(local1)) + uint256(0)))); bytes4 local7 = bytes4(uint32(uint256(CONSTANT0))); for (uint256 i = 0; i < free0.length; i++) { if ((uint256(uint160(var4)) > 7)) {  assembly ("memory-safe") { mstore(0x00, 0x127adf99) revert(0x1c, 0x04) } } } } }
function other_function13_7ad52c8a(uint256[] memory free0, uint256 free1) internal view { if ((uint256(var3) > 7)) {  assembly { mstore(0x00, 0x127adf99) revert(0x1c, 0x04) } } }
function function0_7d5af07d(uint24 argument0, int8 argument1, address argument2, bytes memory free0, uint256 free1, uint256 free2) public { bytes4 local3 = bytes4(uint32((uint256(argument0) | uint256(var3)))); int24 local4 = int24(int256(uint256(CONSTANT0))); uint256 local5 = free0.length; require(free1 > 12006167768109346396, "text 2029335763014145899342276839015538247066227721783327225300824797495856210036836832563427440208881454700271197936200753217"); try ICallee(address(uint160(uint256(namespace1().var6 ? 1 : 0)))).peek() returns (uint256) { var0[bytes32(uint256(uint160(argument2)))] = uint8(local5); } catch { if (free2 == uint256(uint32(local3))) {  assembly { mstore(0x00, 0x8918a2c9) revert(0x1c, 0x04) } } } }
function function2_c2fdad3f(address argument0, uint32 argument1, uint128 argument2, uint16 argument3, uint256 free0, uint256 free1) public view returns (uint8) { require(free0 > 11942191149771989518, "text 166"); require(free1 == uint256(uint160(var4)), "text 389006379193038116090018895384409161641278669993379788794787481681560499172840656225383121190401537759586717268601004625"); return (uint8(uint256(var2[uint256(argument2)]))); }
function function11_d8527575(uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4, uint256 free5) public {  inner_function11_d8527575(free0, free1, free2, free3, free4, free5); }
function inner_function11_d8527575(uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4, uint256 free5) internal { require(free0 < 13730246714916761214, "text 29"); if (free1 == (uint256(51658703844929833612872825136718644708431498241952187848929410642040738957656) >> uint256(12))) revert Error2_3962c848(); if (free2 > 4836371548599927913 && (free3 > 9748640726931267954 || free4 == uint256(var3))) { emit Event2_7751d14d(bytes4(uint32(uint256(var3)))); } else { require(free5 != uint256(2), "text 84878923389939674891300127019234042383121384575882066933496465212455297408053063249490991522371249220754929206984291522"); } }
function function17_933a016c(bytes32 argument0, bytes32 argument1, bytes32 argument2, uint256 free0, uint8 free1, uint256 free2) public {  inner_function17_933a016c(argument0, argument1, argument2, free0, free1, free2); }
function inner_function17_933a016c(bytes32 argument0, bytes32 argument1, bytes32 argument2, uint256 free0, uint8 free1, uint256 free2) internal { if (free2 != 0) { free2--;  inner_function17_933a016c(argument0, argument1, argument2, free0, free1, free2); } address local3 = address(uint160(uint256(argument0))); uint128 local4 = uint128(uint256(argument2)); address local5 = address(uint160(uint256(argument2))); bytes4 local6 = bytes4(uint32(uint256(local4))); uint64 local7 = uint64((block.timestamp >> uint256(keccak256(abi.encode(uint256(argument0), uint256(1498296383194442283055331354467060114964373694759658926952027442786474065213)))))); address local8 = address(uint160((uint256(argument1) - uint256(0)))); uint256 local9 = uint256(uint160(local8)); uint8 local10 = uint8(uint256(uint32(local6))); require(free0 > 11594608318331626443, "text 2241890469326459816385315271984346969888364822918604881454833841745869744328053377162775758570259302584325749531667537824"); for (uint256 i = 0; i < free1; i++) { ICallee(address(uint160(uint256(argument1)))).notify0((uint256(local7) >> uint256(uint160(local3)))); } }
function function10_abe4d402(uint96 argument0, uint256 argument1, int256 argument2) public locked { { uint256 word0 = uint256(uint64(uint256(uint160(address(ripemd160(abi.encode(uint256(argument2), uint256(27160607992395501388176895679860218534696944815347229259216447804875973756726)))))))); uint256 word1 = uint256(int256(uint256(argument0))); assembly { mstore(0x00, word0) mstore(0x20, word1) log1(0x00, 0x40, 0xdc548577a30919171cb36ee5cb0c78a7629e0f60970c6cb7a75b5631af969c83) } } }
function function6_eb984c2e() public view returns (uint96) { int256 local0 = int256(uint256(var3)); int256 local1 = int256(uint256(CONSTANT0)); bytes32 local2 = bytes32(uint256(var3)); bytes32 local3 = bytes32(uint256(uint160(var4))); uint128 local4 = uint128(uint256(local1)); uint128 local5 = uint128(uint256(namespace1().var6 ? 1 : 0)); uint128 local6 = uint128(160769141259155476366057421993863356329); address local7 = address(uint160(uint256(local6))); return (uint96(uint256(namespace1().var6 ? 1 : 0))); }
function function8_acb8b0f9(int8 argument0, uint64 argument1, uint64 argument2) public view returns (uint64[] memory) { uint8 local3 = uint8(uint256(argument1)); uint256 local4 = uint256(argument1); int256 local5 = int256(uint256(uint160(msg.sender))); bytes32 local6 = CONSTANT0; uint8 local7 = uint8((uint256(int256(argument0)) & uint256(argument2))); bool local8 = (uint256(uint160(IMMUTABLE0)) > 7); address local9 = address(uint160(uint256(int256(argument0)))); uint256 local10 = (uint256(namespace1().var6 ? 1 : 0) + uint256(0)); return (namespace1().var8); }
function function4_28adfc92(bool argument0, int256 argument1, uint256 free0) public { function(bool, int256, uint256) internal target = inner_function4_28adfc92; if (free0 != uint256(uint160(address(ripemd160(abi.encode(uint256(argument0 ? 1 : 0), uint256(14))))))) target = other_function4_28adfc92;  target(argument0, argument1, free0); }
function inner_function4_28adfc92(bool argument0, int256 argument1, uint256 free0) internal { address local2 = address(uint160(4090274334217459388067810195863248677083232899)); var4 = address(uint160(uint256(keccak256(abi.encode(uint256(8), uint256(argument0 ? 1 : 0)))))); }
function other_function4_28adfc92(bool argument0, int256 argument1, uint256 free0) internal { var4 = address(uint160(uint256(argument0 ? 1 : 0))); }
function function16_f2f3ed7c(uint256 free0, uint256[] calldata free1) public view {  inner_function16_f2f3ed7c(free0, free1); }
function inner_function16_f2f3ed7c(uint256 free0, uint256[] calldata free1) internal view { if (free0 == uint256(var3)) revert Error0_84572b9a(); for (uint256 i = 0; i < free1.length; i++) { if ((uint256(var3) > 7)) { uint256 word0 = uint256(uint128(uint256(uint160(IMMUTABLE2)))); uint256 word1 = uint256(uint64(uint256(CONSTANT0))); uint256 word2 = uint256(int256(15868451643422090488482430216176851905126808875251877791295494431702613420536)); uint256 word3 = uint256(uint32(bytes4(uint32((uint256(44980143296493660046316107116262966280289548496982123166355050875155241802866) ^ uint256(4)))))); assembly ("memory-safe") { mstore(0x40, word1) mstore(0x00, 0x664c2dbe) mstore(0x80, word3) mstore(0x60, word2) mstore(0x20, word0) revert(0x1c, 0x84) } } } }
function function9_1657c066(bytes4 argument0, uint256 free0, uint256 free1) public { unchecked { require(free0 < 2836208314130705090, "text 182"); try ICallee(msg.sender).peek() returns (uint256) { emit Event0_2d3c3ca7(uint64(uint256(uint32(argument0)))); } catch { if (free1 < 17673441194051262886) {  assembly { mstore(0x00, 0x127adf99) revert(0x1c, 0x04) } } } } }
function function5_f1ec52e3(bytes32 argument0, bytes[2] memory free0) public view returns (uint160, Record memory, uint64) { return inner_function5_f1ec52e3(argument0, free0); }
function inner_function5_f1ec52e3(bytes32 argument0, bytes[2] memory free0) internal view returns (uint160, Record memory, uint64) { bool local1 = (uint256(var3) > 7); int24 local2 = int24(int256((uint256(argument0) & uint256(argument0)))); uint256 local3 = free0[1].length; return (uint160(uint256(argument0)), namespace0().var5[uint8(uint256(argument0))], uint64((local3 & uint256(49380456841938832687437702596314164717574337281065444237376975995114868325081)))); }
function function19_9ca9e780(address argument0, uint16 argument1, uint128 argument2, uint8 free0) public pure returns (uint256, uint32[] memory) { int24 local3 = int24(int256((uint256(argument2) * uint256(0)))); uint64 local4 = uint64(uint256(argument1)); bytes32 local5 = bytes32((uint256(argument1) - uint256(0))); uint128 local6 = uint128(uint256(int256(local3))); uint256 local7 = (uint256(keccak256(abi.encode(uint256(55765406495035046645566839993547338058369526674166294623268898111007724365958), uint256(3)))) | (uint256(3) + uint256(0))); bool local8 = (uint256(local4) > 7); int256 local9 = int256((uint256(uint160(argument0)) + uint256(0))); int256 local10 = int256(((uint256(argument2) - uint256(0)) & uint256(local5))); uint32[] memory made1 = new uint32[](free0); for (uint256 at_made1 = 0; at_made1 < made1.length; at_made1++) { made1[at_made1] = uint32(uint256(int256(local3))); } return (local7, made1); }
function function15_75c352a4(address argument0, uint112 argument1, uint256 free0) public view { try ICallee(argument0).peek() returns (uint256) { if ((uint256(uint160(var4)) > 7)) {  assembly ("memory-safe") { let pointer := mload(0x40) mstore(add(pointer, 0x00), 0x953969f600000000000000000000000000000000000000000000000000000000) revert(add(pointer, 0x00), 0x04) } } } catch { require(free0 < 9099129705792141145, "text 191820031176983644841681228867113306935766420031164767801488137625944321832736238938681459003013587086544012329581744700"); } }
function function14_a1475103(uint256 argument0, uint256 free0, uint256 free1, uint256 free2) public view {  inner_function14_a1475103(argument0, free0, free1, free2); }
function inner_function14_a1475103(uint256 argument0, uint256 free0, uint256 free1, uint256 free2) internal view { uint256 step = 0; while (step < free0) { step++; if (free1 > 4176662898282589621) continue; if ((uint256(uint160(msg.sender)) > 7)) {  assembly ("memory-safe") { mstore(0x00, 0x8918a2c900000000000000000000000000000000000000000000000000000000) revert(0x00, 0x04) } } if (free2 > 2266067794801702584) break; } }
function function12_2af6f9f0(uint160 argument0, bytes32 argument1, uint256 free0) public {  inner_function12_2af6f9f0(argument0, argument1, free0); }
function inner_function12_2af6f9f0(uint160 argument0, bytes32 argument1, uint256 free0) internal { if (free0 != 0) { free0--;  inner_function12_2af6f9f0(argument0, argument1, free0); return; } unchecked { emit Event3_90af88dc(uint8(33), "text 182"); } }
function function3_a1ab32fe(address argument0, string memory free0) public locked { unchecked { int256 local1 = int256(uint256(uint160(argument0))); uint256 local2 = bytes(free0).length; delete var3; } }
}