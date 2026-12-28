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
uint128[5] internal var0;
mapping(address => Sets.Set[3]) internal var1;
mapping(string => int24[]) public var2;
mapping(uint8 => mapping(address => bytes32)) public var3;
int24[] internal var4;
mapping(bytes32 => uint128) public var5;
event Event0_f220a60a(uint128, bytes32 indexed, bytes32 indexed, uint8);
event Event1_e1f4272d(uint8 indexed);
error Error0_49a0bcde(bytes4);
uint256 transient internal lock;
modifier locked() { require(lock == 0, "locked"); lock = 1; _; lock = 0; }
constructor(bool argument0, address argument1, uint8 argument2) public { emit Event1_e1f4272d(argument2); }
function function4_ad77a66e(bytes32 argument0, int8 argument1, uint32 argument2, uint160 argument3, uint256 free0) public {  inner_function4_ad77a66e(argument0, argument1, argument2, argument3, free0); }
function inner_function4_ad77a66e(bytes32 argument0, int8 argument1, uint32 argument2, uint160 argument3, uint256 free0) internal { uint256 local4 = (uint256(argument2) & uint256(int256(argument1))); bytes4 local5 = bytes4(uint32(uint256(int256(argument1)))); if (free0 > 8579653650331013514) { uint256 word0 = uint256(uint32(bytes4(uint32(uint256(argument0))))); assembly { mstore(0x00, 0xac88cf5d) mstore(0x20, word0) revert(0x1c, 0x24) } } var4[uint256(argument0)] = int24(int256(uint256(int256(argument1)))); }
function function1_41e2230a(address argument0, bytes calldata free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4, uint256 free5) public { uint64 local1 = uint64(uint256(uint160(argument0))); uint128 local2 = uint128(27359416501566552154060960437408109032); uint256 local3 = free0.length; if (free1 == uint256(local2)) { uint256 word0 = uint256(uint32(bytes4(uint32(uint256(local2))))); assembly ("memory-safe") { let pointer := mload(0x40) mstore(add(pointer, 0x00), 0xac88cf5d00000000000000000000000000000000000000000000000000000000) mstore(add(pointer, 0x04), word0) revert(add(pointer, 0x00), 0x24) } } if (free2 > 5348375029392714199) { uint256 word0 = uint256(uint32(bytes4(uint32(uint256(uint160(argument0)))))); assembly ("memory-safe") { mstore(0x20, word0) mstore(0x00, 0xac88cf5d) revert(0x1c, 0x24) } } uint256 step = 0; while (step < free3) { step++; if (free4 != (local3 >> uint256(4))) continue; var1[argument0][block.timestamp % 3].add(bytes32(uint256(uint160(argument0)))); if (free5 != uint256(local1)) break; } }
function function0_369667cb(bytes4 argument0, uint256 argument1, string[] calldata free0) public payable { unchecked { uint256 local2 = free0.length; var0[argument1 % 5] = uint128(argument1); } }
function function10_ec8fde1f(bool argument0, uint160 argument1, uint256 free0, uint256 free1) public {  inner_function10_ec8fde1f(argument0, argument1, free0, free1); }
function inner_function10_ec8fde1f(bool argument0, uint160 argument1, uint256 free0, uint256 free1) internal { if (free0 == uint256(argument0 ? 1 : 0)) revert Error0_49a0bcde(bytes4(uint32(uint256(uint160(msg.sender))))); if (free1 != block.timestamp) revert Error0_49a0bcde(bytes4(uint32(block.timestamp))); { uint256 word0 = uint256(uint160(address(uint160(uint256(argument1))))); uint256 word1 = uint256(argument0 ? 1 : 0); assembly ("memory-safe") { mstore(0x00, 0x33a35e34) mstore(0x20, word1) if iszero(call(gas(), word0, 0, 0x1c, 0x24, 0x00, 0x20)) { revert(0x00, 0x00) } } } }
function function3_66b14e44(uint256 free0, uint256 free1, uint256 free2) public {  inner_function3_66b14e44(free0, free1, free2); }
function inner_function3_66b14e44(uint256 free0, uint256 free1, uint256 free2) internal { address local0 = msg.sender; uint256 step = 0; while (step < free0) { step++; if (free1 != uint256(uint160(local0))) continue; {  { uint256 word0 = uint256(uint8(uint256(uint160(msg.sender)))); uint256 word1 = uint256(uint160(msg.sender)); uint256 word2 = (uint256(uint160(local0)) - uint256(0)); assembly ("memory-safe") { mstore(0x20, var3.slot) mstore(0x00, word0) mstore(0x20, keccak256(0x00, 0x40)) mstore(0x00, word1) sstore(keccak256(0x00, 0x40), word2) } } } if (free2 != uint256(uint160(local0))) break; } }
function function5_5d4c5c82(uint64 argument0, bool argument1, uint256 free0) public payable locked { if (free0 > 17491289075723292086) { uint256 word0 = uint256(uint32(bytes4(uint32(uint256(argument1 ? 1 : 0))))); assembly ("memory-safe") { mstore(0x00, 0xac88cf5d) mstore(0x20, word0) revert(0x1c, 0x24) } } var5[bytes32(block.timestamp)] = uint128(block.timestamp); }
function function9_19d34a64(string memory free0, uint8 free1) public { unchecked { bytes4 local0 = bytes4(uint32(block.timestamp)); address local1 = address(uint160(uint256(uint32(local0)))); uint256 local2 = bytes(free0).length; for (uint256 i = 0; i < free1; i++) { { uint256 word0 = uint256(uint160(address(uint160(block.timestamp)))); uint256 word1 = uint256(uint160(local1)); assembly { mstore(0x00, 0x05454f98) mstore(0x20, word1) if iszero(call(gas(), word0, 0, 0x1c, 0x24, 0x00, 0x20)) { revert(0x00, 0x00) } } } } } }
function function8_56ad9cbf(uint160 argument0, Record[] calldata free0, uint256 free1) public view {  inner_function8_56ad9cbf(argument0, free0, free1); }
function inner_function8_56ad9cbf(uint160 argument0, Record[] calldata free0, uint256 free1) internal view { uint256 local1 = uint256(keccak256(abi.encode(uint256(argument0), uint256(29470966495334519700966513760630095924160748030618178786880324551628733387629)))); address local2 = address(uint160(5457238546844259775116589645767758561823622410)); uint256 local3 = free0.length; try ICallee(msg.sender).peek() returns (uint256) { if ((block.timestamp > 7)) { uint256 word0 = uint256(uint32(bytes4(uint32(uint256(uint160(local2)))))); assembly ("memory-safe") { mstore(0x00, 0xac88cf5d) mstore(0x20, word0) revert(0x1c, 0x24) } } } catch { require(free1 == block.timestamp, "text 1142336843171986861330153304036559947860010475384106888536399326147393101573993580307860952937760210912691460025053440758"); } }
function function2_d50e27bc(bytes[2] memory free0) public {  inner_function2_d50e27bc(free0); }
function inner_function2_d50e27bc(bytes[2] memory free0) internal { uint256 local0 = free0[1].length; var2["text 2436983075915997526772971366534057031808850173657892573080969873669422492911394971402177260840433415506429750412830380687"][block.timestamp] = int24(int256(local0)); }
function function7_f1b9ed48(bytes32 argument0, int256 argument1, bool argument2, uint8 argument3) public { unchecked { uint128 local4 = uint128(uint256(argument0)); uint256 local5 = uint256(argument0); uint128 local6 = uint128(block.timestamp); bytes4 local7 = bytes4(uint32(uint256(local6))); uint128 local8 = uint128(uint256(uint160(address(ripemd160(abi.encode(local5, block.timestamp)))))); uint128 local9 = uint128(block.timestamp); int256 local10 = int256(uint256(uint160(msg.sender))); uint8 local11 = uint8((uint256(uint160(msg.sender)) ^ (local5 | uint256(local9)))); { uint256 word0 = uint256(uint8((uint256(10) + uint256(0)))); assembly ("memory-safe") {  log2(0x00, 0x00, 0x97d710680e4f13343cd48c59db2b4c34a59fb14a844338adf8cd9010cf4407b3, word0) } } } }
function function6_6a9719cd(bytes4 argument0) public locked { uint128 local1 = uint128(uint256(uint32(argument0))); emit Event0_f220a60a(uint128((uint256(50585776863547333633619264763599552476490240416498336221420985502852564327377) + uint256(0))), bytes32(uint256(uint32(argument0))), keccak256(abi.encode(uint256(local1), uint256(54584889065178629031153596017033300490283884303089892814637100768423040751994))), uint8(uint256(uint32(argument0)))); }
}