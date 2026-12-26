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
contract Generated {
struct Record { uint256 count; address owner; bool open; }
struct Note { int24 level; string text; bytes32[] tags; }
enum Phase { Idle, Open, Closed }
using Sets for Sets.Set; using Ledgers for Ledgers.Ledger;
mapping(uint8 => int256) internal var0;
mapping(uint256 => int24) internal var1;
mapping(uint256 => mapping(address => Record)) internal var2;
uint64 public var3;
event Event0_4b57650d();
event Event1_b1804b94(address, uint256);
event Event2_a818abad(bool);
error Error0_dcccf738(string);
error Error1_c001e219(string, bytes32, int256);
error Error2_75bad161(int256, bytes4, uint64, bytes32);
uint256 immutable IMMUTABLE0 = uint256(2670603328868625503496921300032157384055685760783518250435600992284304506937);
uint256 immutable IMMUTABLE1 = uint256(1);
uint256 internal lock;
modifier locked() { require(lock == 0, "locked"); lock = 1; _; lock = 0; }
constructor() public { emit Event2_a818abad(((uint256(2131735778506066040683357326366176874523917614386352695228415258877332442230) & uint256(9223064008630940554576772097173662780924911063291460258690124670140926529351)) > 7)); }
function function7_18298c2c(Phase argument0, uint256[] memory free0) public view { address local1 = address(uint160(uint256(argument0))); for (uint256 i = 0; i < free0.length; i++) { if ((uint256(var3) > 7)) revert Error1_c001e219("text 48", bytes32(uint256(argument0)), int256((uint256(uint160(local1)) >> uint256(22279571968782353851306425806834354925956778017073397692713082087645252797412)))); } }
function function8_435a946c(uint256 free0, uint8 free1) public view { if (free0 == IMMUTABLE1) revert Error0_dcccf738("text 224"); for (uint256 i = 0; i < free1; i++) { if ((uint256(var3) > 7)) { uint256 word0 = uint256(int256((uint256(32226593764425322016525523625758930069896989538940279574076991506390167446054) >> uint256(29203904698577329429911339251358781075858771403595212751115534910811377338810)))); uint256 word1 = uint256(uint32(bytes4(uint32(block.timestamp)))); uint256 word2 = uint256(var3); uint256 word3 = uint256(bytes32(uint256(var3))); assembly { let pointer := mload(0x40) mstore(add(pointer, 0x00), 0x6d2189b300000000000000000000000000000000000000000000000000000000) mstore(add(pointer, 0x04), word0) mstore(add(pointer, 0x24), word1) mstore(add(pointer, 0x44), word2) mstore(add(pointer, 0x64), word3) revert(add(pointer, 0x00), 0x84) } } } }
function function9_324eb4fc(uint160 argument0, uint128 argument1, uint8 free0) public { uint256 local2 = (uint256(argument0) >> uint256(argument0)); uint256 local3 = (uint256(argument1) >> uint256(sha256(abi.encode(uint256(argument1), uint256(34496212176327951156077598741415503101275685476195490511940809068809392720934))))); for (uint256 i = 0; i < free0; i++) { ICallee(address(uint160(uint256(argument1)))).notify1(local3); } }
function function10_66efd5c5(address[2][] calldata free0, uint256 free1, uint256 free2, uint256 free3) public { bool local0 = (uint256(uint160(msg.sender)) > 7); uint8 local1 = uint8(block.timestamp); uint8 local2 = uint8(uint256(local0 ? 1 : 0)); uint8 local3 = uint8(4); address local4 = address(uint160((uint256(uint160(msg.sender)) ^ uint256(local3)))); address local5 = address(uint160(3136307259861250348239527192502806473686084392)); bytes4 local6 = bytes4(uint32(((uint256(local1) | uint256(uint160(local5))) | uint256(local2)))); uint256 local7 = uint256(local3); uint256 local8 = free0.length; uint256 step = 0; while (step < free1) { step++; if (free2 < 1561806888445833263) continue; { uint256 word0 = uint256(uint160(address(uint160(uint256(var3))))); uint256 word1 = uint256(local3); assembly { mstore(0x00, 0x4f78de67) mstore(0x20, word1) if iszero(call(gas(), word0, 0, 0x1c, 0x24, 0x00, 0x20)) { returndatacopy(0x00, 0x00, returndatasize()) revert(0x00, returndatasize()) } } } if (free3 > 935622807362557278) break; } }
function function11_5310788a(bytes16 argument0, Phase argument1, address argument2, uint128 argument3) public pure returns (bytes4) { bytes32 local4 = bytes32((uint256(uint128(argument0)) | uint256(0))); return (bytes4(uint32((uint256(local4) + uint256(0))))); }
function function3_2cfc66ce(int24 argument0, Record[] memory free0) public locked {  inner_function3_2cfc66ce(argument0, free0); }
function inner_function3_2cfc66ce(int24 argument0, Record[] memory free0) internal { uint256 local1 = free0.length; emit Event0_4b57650d(); }
function function5_c223a12a(bytes4 argument0, int128 argument1, bytes32 argument2, string[] calldata free0) public { bytes32 local3 = bytes32(uint256(int256(argument1))); uint256 local4 = uint256(uint32(argument0)); uint256 local5 = free0.length; emit Event2_a818abad((local4 > 7)); }
function function1_c954295a(uint256[] memory free0) public {  inner_function1_c954295a(free0); }
function inner_function1_c954295a(uint256[] memory free0) internal { for (uint256 i = 0; i < free0.length; i++) { var1[uint256(var3)] = int24(int256(uint256(var3))); } }
function function0_7049f6ba(uint24 argument0, uint8 argument1, uint256 argument2, uint256 free0) public view returns (int8) { return inner_function0_7049f6ba(argument0, argument1, argument2, free0); }
function inner_function0_7049f6ba(uint24 argument0, uint8 argument1, uint256 argument2, uint256 free0) internal view returns (int8) { if (free0 != 0) { free0--; return inner_function0_7049f6ba(argument0, argument1, argument2, free0); } return (int8(int256(load_var0(uint256(uint8(argument2)))))); }
function function2_da7d1bd(bytes4 argument0, uint256 argument1, uint256 argument2, uint112 argument3, Record[] calldata free0, uint256 free1, uint256 free2, uint256 free3) public {  inner_function2_da7d1bd(argument0, argument1, argument2, argument3, free0, free1, free2, free3); }
function inner_function2_da7d1bd(bytes4 argument0, uint256 argument1, uint256 argument2, uint112 argument3, Record[] calldata free0, uint256 free1, uint256 free2, uint256 free3) internal { if (free3 != 0) { free3--;  inner_function2_da7d1bd(argument0, argument1, argument2, argument3, free0, free1, free2, free3); } int256 local4 = int256(uint256(uint32(argument0))); uint256 local5 = uint256(38309668889856877996488181326093544042073506518842335452958041503590784113633); bytes32 local6 = bytes32((argument2 - argument1)); bytes32 local7 = bytes32((uint256(local6) * argument1)); int256 local8 = int256(uint256(argument3)); int256 local9 = local8; uint64 local10 = uint64(argument2); bytes4 local11 = bytes4(uint32(uint256(local10))); uint256 local12 = free0.length; require(free1 != (uint256(uint32(argument0)) * argument1), "text 1908827908102647049355977629329443159554591394209704022137387805806964929894412015158412881010995493884217581412711765991"); if (free2 != local5) revert Error1_c001e219("text 154", bytes32(uint256(var3)), int256(uint256(uint160(msg.sender)))); { Record storage record = var2[uint256(argument3)][address(uint160(argument2))]; record.count = uint256(local7); record.open = (uint256(keccak256(abi.encode(uint256(21551643409532719547303421863412331257269868387396824558665575086468693702716), uint256(local4)))) > 7); } }
function function4_23ddd120(uint24 argument0, int256 argument1, uint256 free0, uint256 free1, uint8 free2, uint256 free3) public {  inner_function4_23ddd120(argument0, argument1, free0, free1, free2, free3); }
function inner_function4_23ddd120(uint24 argument0, int256 argument1, uint256 free0, uint256 free1, uint8 free2, uint256 free3) internal { if (free3 != 0) { free3--;  inner_function4_23ddd120(argument0, argument1, free0, free1, free2, free3); return; } int256 local2 = int256(uint256(argument0)); if (free0 < 2636874795032492616) revert Error1_c001e219("text 61", bytes32(uint256(63468528524054719045284379409733133811251605473701876470330445516377803970542)), local2); require(free1 == uint256(uint160(msg.sender)), "text 255113505606509799038768344091381495799304251588261511206101730723039371311033294238084512204846592477592122178272680592"); for (uint256 i = 0; i < free2; i++) { emit Event1_b1804b94(address(uint160(5704739457071151172599753311763501922168149556)), uint256(local2)); } }
function function6_a151aece(uint8 argument0, uint256[] calldata free0) public view {  inner_function6_a151aece(argument0, free0); }
function inner_function6_a151aece(uint8 argument0, uint256[] calldata free0) internal view { bytes4 local1 = bytes4(uint32(uint256(argument0))); for (uint256 i = 0; i < free0.length; i++) { if ((uint256(var3) > 7)) revert Error0_dcccf738("text 2087644934180941458395670714550535155935631755825997005716380048045332591536797907287859145173583149358458957366406399527"); } }
function load_var0(uint256 word0) internal view returns (uint256 r) {  assembly { mstore(0x00, word0) mstore(0x20, var0.slot) r := sload(keccak256(0x00, 0x40)) } }
}