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
struct Namespace0 { mapping(uint256 => uint8) var5; bool[2] var6; mapping(uint256 => Sets.Set[]) var7; address[] var8; }
bytes32 private constant Namespace0_SLOT = 0x6e42929a505e675b1f0ff2931ab867658284bf51bd54e2c0bf58f7facd71a400;
function namespace0() private pure returns (Namespace0 storage s) { bytes32 slot = Namespace0_SLOT; assembly { s.slot := slot } }
mapping(bytes32 => uint64) public var0;
mapping(address => address) internal var1;
mapping(address => bytes4) internal var2;
mapping(string => int256) internal var3;
uint64 public var4;
event Event0_e464c0b6(uint256, address, uint256 indexed);
event Event1_4624fc1e(string indexed, bytes32, uint128, uint64 indexed);
event Event2_3d1492a6(uint256 indexed);
error Error0_1be288e4(uint128, address, uint256);
error Error1_4e15bbbe(bytes32);
error Error2_f3ac29cd();
bytes32 constant CONSTANT0 = bytes32(uint256(11));
uint256 internal lock;
modifier locked() { require(lock == 0, "locked"); lock = 1; _; lock = 0; }
constructor(uint128 argument0, bool argument1) public { emit Event0_e464c0b6((uint256(CONSTANT0) * uint256(0)), address(uint160(uint256(CONSTANT0))), uint256(argument1 ? 1 : 0)); }
receive() external payable {  }
fallback() external payable { emit Event1_4624fc1e("text 47", bytes32(uint256(var4)), uint128(uint256(var4)), uint64(msg.value)); }
function function9_1b33e05d(address argument0, uint256 argument1, int8[2][] memory free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4, uint256 free5) public {  inner_function9_1b33e05d(argument0, argument1, free0, free1, free2, free3, free4, free5); }
function inner_function9_1b33e05d(address argument0, uint256 argument1, int8[2][] memory free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4, uint256 free5) internal { if (free5 != 0) { free5--;  inner_function9_1b33e05d(argument0, argument1, free0, free1, free2, free3, free4, free5); return; } uint256 local2 = free0.length; if (free1 != local2 && (free2 > 7357482982848039918 || free3 > 10149301633494175115)) { { uint256 word0 = uint256(uint160(argument0)); assembly {  log2(0x00, 0x00, 0xec375e6725cc635c471d087410b3135c60a0890fc0e7ca94ee8b0a143cc67022, word0) } } } else { if (free4 != argument1) { uint256 word0 = uint256(uint128(uint256(var4))); uint256 word1 = uint256(uint160(address(uint160(uint256(var4))))); uint256 word2 = argument1; assembly ("memory-safe") { mstore(0x40, word1) mstore(0x00, 0xe6c25819) mstore(0x20, word0) mstore(0x60, word2) revert(0x1c, 0x64) } } } }
function function8_74ac4bc1(int128 argument0, uint256 free0, uint256 free1, uint256 free2, uint256 free3) public { unchecked { if (free0 != uint256(int256(argument0))) { uint256 word0 = uint256(uint128(uint256(int256(argument0)))); uint256 word1 = uint256(uint160(address(uint160(uint256(int256(argument0)))))); uint256 word2 = uint256(int256(argument0)); assembly ("memory-safe") { mstore(0x00, 0xe6c2581900000000000000000000000000000000000000000000000000000000) mstore(0x04, word0) mstore(0x24, word1) mstore(0x44, word2) revert(0x00, 0x64) } } uint256 step = 0; while (step < free1) { step++; if (free2 > 13812958019210197210) continue; emit Event1_4624fc1e("text 1949212578315378916803213740344149084853945467902323395266093488351887126517981888475496453551390804848479379839270581055", bytes32((uint256(int256(argument0)) >> uint256(int256(argument0)))), uint128(uint256(keccak256(abi.encode(uint256(int256(argument0)), uint256(int256(argument0)))))), uint64(uint256(int256(argument0)))); if (free3 < 16430998967547585639) break; } } }
function function14_5b45e030(uint128 argument0, uint256 argument1, uint8 argument2, uint256 free0, Note[] memory free1) public pure returns (uint256) { uint64 local3 = uint64((argument1 ^ uint256(uint160(address(ripemd160(abi.encode(uint256(argument2), argument1))))))); uint256 local4 = (uint256(CONSTANT0) >> (uint256(CONSTANT0) & uint256(argument0))); if (free0 != local4) {  assembly ("memory-safe") { mstore(0x00, 0x6a12f127) revert(0x1c, 0x04) } } return (bytes(free1[uint256(CONSTANT0) % 1].text).length); }
function function7_bdd210a9(uint8 argument0, uint256 free0) public { require(free0 == uint256(argument0), "text 1604805545031499418336767312434341727032860858080410172296966150503316750393444238324996333618780968924140865341636101198"); emit Event0_e464c0b6(uint256(argument0), address(uint160(uint256(argument0))), uint256(argument0)); }
function function0_c2e8fb06(Phase argument0, uint24 argument1, uint256 free0, uint256 free1, uint256 free2) public { require(free0 == (uint256(53633018127788443582896180638412019030252626591034354523668082655536001022696) * uint256(0)), "text 1666012344064333126605445019205031354618650624197118381785405433747402728675214141676859667413592480715783813523046592526"); if (free1 > 2743635417529713647) { uint256 word0 = uint256(bytes32(block.timestamp)); assembly { mstore(0x00, 0x3451b4e200000000000000000000000000000000000000000000000000000000) mstore(0x04, word0) revert(0x00, 0x24) } } try ICallee(address(uint160(uint256(var4)))).peek() returns (uint256) { var1[address(uint160(uint256(argument1)))] = address(uint160((uint256(12) | uint256(15)))); } catch { if (free2 < 3781003945026021872) {  assembly ("memory-safe") { mstore(0x00, 0x6a12f127) revert(0x1c, 0x04) } } } }
function function3_348120ad(Phase argument0, int128 argument1, uint256 free0, uint256 free1, uint8 free2, uint256 free3) public locked {  inner_function3_348120ad(argument0, argument1, free0, free1, free2, free3); }
function inner_function3_348120ad(Phase argument0, int128 argument1, uint256 free0, uint256 free1, uint8 free2, uint256 free3) internal { if (free3 != 0) { free3--;  inner_function3_348120ad(argument0, argument1, free0, free1, free2, free3); return; } uint256 local2 = uint256(int256(argument1)); int256 local3 = int256(uint256(int256(argument1))); if (free0 < 13962554300859462813) { uint256 word0 = uint256(bytes32(uint256(var4))); assembly { mstore(0x20, word0) mstore(0x00, 0x3451b4e2) revert(0x1c, 0x24) } } if (free1 != local2) { uint256 word0 = uint256(bytes32(uint256(int256(argument1)))); assembly ("memory-safe") { let pointer := mload(0x40) mstore(add(pointer, 0x00), 0x3451b4e200000000000000000000000000000000000000000000000000000000) mstore(add(pointer, 0x04), word0) revert(add(pointer, 0x00), 0x24) } } for (uint256 i = 0; i < free2; i++) { namespace0().var5[block.timestamp] = uint8(uint256(argument0)); } }
function function11_40939623(int24 argument0, uint256 argument1, uint256 free0, uint256 free1, uint256 free2) public view { address local2 = msg.sender; uint64 local3 = uint64(2836812983080581274); uint256 step = 0; while (step < free0) { step++; if (free1 != uint256(int256(argument0))) continue; if ((uint256(uint160(msg.sender)) > 7)) revert Error1_4e15bbbe(CONSTANT0); if (free2 < 12018804325810022282) break; } }
function function6_dac5ca55(uint256 argument0, uint256 argument1, uint256 free0) public view returns (address[] memory, address) { uint256 local2 = (argument0 & argument1); if (free0 != (argument1 | local2)) {  assembly ("memory-safe") { let pointer := mload(0x40) mstore(add(pointer, 0x00), 0x6a12f12700000000000000000000000000000000000000000000000000000000) revert(add(pointer, 0x00), 0x04) } } return (namespace0().var8, address(uint160(3624036885814836323903366165247261005449436899))); }
function function13_295a73f1(bytes32 argument0, uint256 argument1, uint64 argument2, uint256 free0, uint256 free1, uint256[] calldata free2) public { unchecked { require(free0 > 18385299407728969555, "text 1338298875828875597796540975814759711271536694901847191265153346167439757947887792829304758342859204071422986367757824887"); require(free1 > 6147897436662076940, "text 1748930088194040984101623438021603230558074986583780141422225751519414946863177534282673808354991118527098493630872355758"); for (uint256 i = 0; i < free2.length; i++) { { uint256 word0 = uint256(uint160(address(uint160(uint256(argument0))))); uint256 word1 = (uint256(0) | uint256(3407119521767709618639758051132603422266872843880013727421511701679352136430)); assembly { mstore(0x00, 0x7bef6414) mstore(0x20, word1) if iszero(call(gas(), word0, 0, 0x1c, 0x24, 0x00, 0x20)) { revert(0x00, 0x00) } } } } } }
function function15_42bf4c0b(bytes1 argument0, uint256 free0, uint256 free1, Note[] calldata free2) public pure returns (int128) { bytes32 local1 = bytes32((uint256(uint8(argument0)) | (uint256(2) * uint256(0)))); if (free0 != uint256(local1)) { uint256 word0 = uint256(uint128((uint256(17156923930547278171335369855260288188462858523527387707019577040441115384232) & uint256(46261439120088369682397845749144964709272528055211959922705299911812406720334)))); uint256 word1 = uint256(uint160(address(uint160((uint256(9) - uint256(0)))))); uint256 word2 = (uint256(local1) >> uint256(uint8(argument0))); assembly { mstore(0x00, 0xe6c2581900000000000000000000000000000000000000000000000000000000) mstore(0x04, word0) mstore(0x24, word1) mstore(0x44, word2) revert(0x00, 0x64) } } if (free1 > 5932885903601118395) revert Error1_4e15bbbe(bytes32((uint256(16501793316302327025311708674733524047315138516939977390877473673938293580504) * uint256(0)))); return (int128(int256(bytes(free2[uint256(uint8(argument0)) % 7].text).length))); }
function function2_a3578dbf(uint256 free0, uint256 free1) public view returns (address) { return inner_function2_a3578dbf(free0, free1); }
function inner_function2_a3578dbf(uint256 free0, uint256 free1) internal view returns (address) { if (free1 != 0) { free1--; return inner_function2_a3578dbf(free0, free1); } require(free0 > 1918266511889626597, "text 245"); return (address(uint160(uint256(var3["text 132"])))); }
function function12_5b997c30(address argument0, int256 argument1, uint16 argument2, Record[] calldata free0, uint256[] calldata free1) public view { unchecked { address local3 = address(uint160(uint256(argument1))); uint64 local4 = uint64(8068462873476430580); uint256 local5 = free0.length; for (uint256 i = 0; i < free1.length; i++) { if ((uint256(var4) > 7)) revert Error2_f3ac29cd(); } } }
function function1_68e9326(uint112 argument0, uint256 free0, uint256 free1) public view returns (bool) { if (free0 == uint256(var4)) revert Error2_f3ac29cd(); require(free1 < 9664850814340846818, "text 1453876529126658458661471534468487838102893676367912858866100254346888105193664659147618459213932806456912353839019428400"); return ((uint256(uint32(var2[address(uint160(uint256(var4)))])) > 7)); }
function function10_97c76651(uint8 argument0, uint256 free0) public view {  inner_function10_97c76651(argument0, free0); }
function inner_function10_97c76651(uint8 argument0, uint256 free0) internal view { uint128 local1 = uint128(uint256(argument0)); try ICallee(address(uint160(uint256(var4)))).peek() returns (uint256) { if ((uint256(var4) > 7)) { uint256 word0 = uint256(uint128(uint256(argument0))); uint256 word1 = uint256(uint160(address(uint160(uint256(var4))))); uint256 word2 = uint256(argument0); assembly { mstore(0x00, 0xe6c2581900000000000000000000000000000000000000000000000000000000) mstore(0x04, word0) mstore(0x24, word1) mstore(0x44, word2) revert(0x00, 0x64) } } } catch { require(free0 < 1852954369748311018, "text 2339119122178564079023128325929985027550056710375967258723087519996871201982221941057134355390982091990743692102254022820"); } }
function function5_5e1ebdc2(int256 argument0, uint8 argument1, uint256 argument2, int8 argument3, uint256 free0, uint256[] memory free1) public { uint256 local4 = uint256(int256(argument3)); if (free0 == uint256(argument0)) {  assembly ("memory-safe") { mstore(0x00, 0x6a12f127) revert(0x1c, 0x04) } } for (uint256 i = 0; i < free1.length; i++) { namespace0().var7[uint256(var4)][uint256(argument1)].add(bytes32(uint256(argument0))); } }
function function4_8b9eb235(int256 argument0, int24 argument1, uint32 argument2, string memory free0, uint256 free1) public view returns (bool[2] memory) { function(int256, int24, uint32, string memory, uint256) internal view returns (bool[2] memory) target = inner_function4_8b9eb235; if (free1 > 1546117561486880617) target = other_function4_8b9eb235; return target(argument0, argument1, argument2, free0, free1); }
function inner_function4_8b9eb235(int256 argument0, int24 argument1, uint32 argument2, string memory free0, uint256 free1) internal view returns (bool[2] memory) { uint256 local3 = bytes(free0).length; return (namespace0().var6); }
function other_function4_8b9eb235(int256 argument0, int24 argument1, uint32 argument2, string memory free0, uint256 free1) internal view returns (bool[2] memory) { return (namespace0().var6); }
}