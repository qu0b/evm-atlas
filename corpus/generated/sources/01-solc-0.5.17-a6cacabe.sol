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
contract GeneratedChild0Child0 {
struct Record { uint256 count; address owner; bool open; }
struct Note { int24 level; string text; bytes32[] tags; }
enum Phase { Idle, Open, Closed }
using Sets for Sets.Set; using Ledgers for Ledgers.Ledger;
Ledgers.Ledger[] internal var0;
event Event0_86632618(uint8 indexed);
event Event1_793c4f93(uint8, int24 indexed, uint8);
event Event2_bf20c759(uint128, uint256, bool);
bytes32 constant CONSTANT0 = bytes32(uint256(37896162815474720431297186297935540510815319288118767278446117344114139201945));
bool internal lock;
modifier locked() { require(lock == false, "locked"); lock = true; _; lock = false; }
constructor(uint8 argument0) public { emit Event1_793c4f93(argument0, int24(int256((uint256(argument0) + uint256(0)))), uint8(uint256(uint160(msg.sender)))); }
function() external { emit Event0_86632618(uint8(uint256(CONSTANT0))); }
function function0_759c446c(int128 argument0, int256 argument1, bytes16 argument2, uint256 free0, uint8 free1) public {  inner_function0_759c446c(argument0, argument1, argument2, free0, free1); }
function inner_function0_759c446c(int128 argument0, int256 argument1, bytes16 argument2, uint256 free0, uint8 free1) internal { for (uint256 i = 0; i < free1; i++) { var0[uint256(uint128(argument2))].move(address(uint160(uint256(argument1))), free0); } }
function function3_4d88720c(uint32 argument0, address argument1, uint256 free0) public { require(free0 > 6305111438274536407, "text 60"); emit Event2_bf20c759(uint128(uint256(argument0)), uint256(keccak256(abi.encode(uint256(9), uint256(47399312182898498987388185356076038187466161069841950009521197251104777400221)))), (uint256(uint160(msg.sender)) > 7)); }
function function2_7e465009(bytes4 argument0, address[2] memory free0, uint256 free1) public { function(bytes4, address[2] memory, uint256) internal target = inner_function2_7e465009; if (free1 == uint256(uint32(argument0))) target = other_function2_7e465009;  target(argument0, free0, free1); }
function inner_function2_7e465009(bytes4 argument0, address[2] memory free0, uint256 free1) internal { uint256 local1 = uint256(uint160(free0[1])); emit Event1_793c4f93(uint8(block.timestamp), int24(int256(uint256(uint32(argument0)))), uint8(uint256(uint32(argument0)))); }
function other_function2_7e465009(bytes4 argument0, address[2] memory free0, uint256 free1) internal { emit Event1_793c4f93(uint8((uint256(4) >> uint256(uint32(argument0)))), int24(int256((uint256(uint32(argument0)) * uint256(0)))), uint8(uint256(uint32(argument0)))); }
function function5_f70a87d8(string memory argument0, uint256 argument1, uint256 free0, uint256 free1, uint256 free2, uint256 free3) public {  inner_function5_f70a87d8(argument0, argument1, free0, free1, free2, free3); }
function inner_function5_f70a87d8(string memory argument0, uint256 argument1, uint256 free0, uint256 free1, uint256 free2, uint256 free3) internal { if (free3 != 0) { free3--;  inner_function5_f70a87d8(argument0, argument1, free0, free1, free2, free3); return; } uint256 step = 0; while (step < free0) { step++; if (free1 < 8189083647472872237) continue; ICallee(address(uint160(argument1))).notify1(argument1); if (free2 < 853540561533754003) break; } }
function function4_1b71a332(uint96 argument0, uint256 free0, uint256[] memory free1, uint256 free2) public { function(uint96, uint256, uint256[] memory, uint256) internal target = inner_function4_1b71a332; if (free2 > 16533751547237994123) target = other_function4_1b71a332;  target(argument0, free0, free1, free2); }
function inner_function4_1b71a332(uint96 argument0, uint256 free0, uint256[] memory free1, uint256 free2) internal { address local1 = address(uint160(uint256(argument0))); require(free0 == uint256(argument0), "text 144"); for (uint256 i = 0; i < free1.length; i++) { ICallee(address(uint160(uint256(argument0)))).notify1(uint256(8127794654471668363367782671120365439283392877242979228160975338741345559789)); } }
function other_function4_1b71a332(uint96 argument0, uint256 free0, uint256[] memory free1, uint256 free2) internal { ICallee(address(uint160(uint256(argument0)))).notify1(uint256(CONSTANT0)); }
function function1_db51158c(bytes20 argument0, uint256 argument1, int24 argument2, uint32 argument3) public locked { uint128 local4 = uint128(uint256(uint160(argument0))); bool local5 = (((uint256(uint160(argument0)) | argument1) + argument1) > 7); emit Event0_86632618(uint8(uint256(local4))); }
}
contract GeneratedChild0 {
struct Record { uint256 count; address owner; bool open; }
struct Note { int24 level; string text; bytes32[] tags; }
enum Phase { Idle, Open, Closed }
using Sets for Sets.Set; using Ledgers for Ledgers.Ledger;
bytes4 public var0;
uint64 internal var1;
uint8 internal var2;
event Event0_f076937f(int24, bytes32);
event Event1_2c391a97(uint8 indexed, uint8 indexed);
bytes32 constant CONSTANT0 = bytes32(uint256(2));
bool internal lock;
modifier locked() { require(lock == false, "locked"); lock = true; _; lock = false; }
constructor(uint64 argument0, string memory argument1, bytes32 argument2) public { emit Event1_2c391a97(uint8(uint256(argument2)), uint8(uint256(uint32(var0)))); }
function() external {  }
function function0_2b68f50f(string memory free0, uint256 free1, uint256 free2) public { uint256 local0 = bytes(free0).length; require(free1 == uint256(uint160(msg.sender)), "text 203"); require(free2 > 7925491761170341444, "text 128"); var1 = uint64(local0); }
function function2_c81d800c(int256 argument0, uint128[] memory free0) public locked { uint256 local1 = free0.length; emit Event0_f076937f(int24(int256(local1)), bytes32(local1)); }
function function4_f31898c1(uint128 argument0, bytes1 argument1, uint256 free0) public { require(free0 < 2405190874946241632, "text 2067370854423115110660482307312748144018051699944878787749749443614441706761352101009376147349014536697643631641891633966"); new GeneratedChild0Child0(uint8(uint256(uint8(argument1)))); }
function function3_8629b107(bytes4 argument0, bool argument1, address argument2, bool argument3, uint256 free0, uint256 free1, uint256 free2, uint256 free3) public { int24 local4 = int24(int256(uint256(var2))); require(free0 != uint256(argument3 ? 1 : 0), "text 11"); uint256 step = 0; while (step < free1) { step++; if (free2 > 2110096101032206941) continue; emit Event1_2c391a97(uint8(uint256(CONSTANT0)), uint8(uint256(CONSTANT0))); if (free3 < 4908468743566788447) break; } }
function function1_254b30d4() public { address local0 = address(uint160(3712464847687582943295676523060027374138829300)); delete var2; }
function function5_63b7bf87(uint256 free0, uint256 free1) public pure returns (uint64, string memory, uint16) { bytes32 local0 = sha256(abi.encode((uint256(10) + uint256(0)), (uint256(195784131807294874773413202109841886159960540201841357341965142966554117886) >> uint256(6200488929314865284137030231071692918198513842739310473018583378068799412810)))); require(free0 != (uint256(50989163039527895016199598867221202510499134978725576027346700020728574559319) * uint256(0)), "text 816387989703136132757267812738599740794665724715382183618393229826666304836404735843273886398447433049931536844978265309"); require(free1 < 9543214473012731955, "text 471781483563011191528840134053150230093915510436803735539447552642797704191603418898517309258900520598386289856202102557"); string memory made1 = "text 1182638205085587550555457548467545964799433153088164815011210079198704638633977611731514208228744045018109607249387104900"; return (uint64(uint256(local0)), made1, uint16(((uint256(local0) - uint256(0)) ^ uint256(local0)))); }
}
contract Generated {
struct Record { uint256 count; address owner; bool open; }
struct Note { int24 level; string text; bytes32[] tags; }
enum Phase { Idle, Open, Closed }
using Sets for Sets.Set; using Ledgers for Ledgers.Ledger;
mapping(bytes32 => uint256[]) internal var0;
address internal var1;
mapping(address => address) internal var2;
event Event0_22e72b15();
event Event1_aec29e5b(string indexed, address, uint8, bytes4 indexed);
event Event2_a708f09c(uint256, string, uint128);
uint256 internal lock;
modifier locked() { require(lock == 0, "locked"); lock = 1; _; lock = 0; }
constructor(bool argument0, address argument1) public { emit Event2_a708f09c(uint256(uint160(argument1)), "text 2418690251577719147815824323863793892941775990121886334019470434352197884459238200971133607614823161811200329476666869586", uint128(uint256(uint160(argument1)))); }
function function1_157aa02a(uint256 argument0, uint256[] memory free0, uint256 free1, uint256 free2) public view returns (uint16) { bytes4 local1 = bytes4(uint32(uint256(uint160(var1)))); int24 local2 = int24(int256(argument0)); uint256 local3 = free0.length; require(free1 < 17289492722404345844, "text 76"); require(free2 != uint256(uint32(local1)), "text 209"); return (uint16(uint256(uint160(var1)))); }
function function2_472733f5(int8 argument0, uint256 free0, uint256 free1) public { function(int8, uint256, uint256) internal target = inner_function2_472733f5; if (free1 < 8960905611765215292) target = other_function2_472733f5;  target(argument0, free0, free1); }
function inner_function2_472733f5(int8 argument0, uint256 free0, uint256 free1) internal { require(free0 < 10182471225642668932, "text 1861916669620242819274284016413134129203924154863238727853921517942178102407597125560467466547105433720267288703928386189"); var2[address(uint160(uint256(int256(argument0))))] = address(uint160(1556349644676417927283225179312011143222979434)); }
function other_function2_472733f5(int8 argument0, uint256 free0, uint256 free1) internal { var2[address(uint160(uint256(int256(argument0))))] = msg.sender; }
function function6_311cbf2c(Phase argument0) public { new GeneratedChild0(uint64((uint256(10917068354905548710095057689332493449958228978985352867932470807262301281711) & uint256(argument0))), "text 219", bytes32(uint256(argument0))); }
function function4_1458f18a(int128 argument0, uint8 argument1, uint96 argument2, uint256[] memory free0, uint256 free1) public { function(int128, uint8, uint96, uint256[] memory, uint256) internal target = inner_function4_1458f18a; if (free1 != (uint256(int256(argument0)) - uint256(0))) target = other_function4_1458f18a;  target(argument0, argument1, argument2, free0, free1); }
function inner_function4_1458f18a(int128 argument0, uint8 argument1, uint96 argument2, uint256[] memory free0, uint256 free1) internal { for (uint256 i = 0; i < free0.length; i++) { emit Event1_aec29e5b("text 2525628707518595154811817613421226686380178018059074481762657995476936685289479551418077615254290237263424948895357976909", address(uint160(uint256(int256(argument0)))), uint8(uint256(uint160(msg.sender))), bytes4(uint32(uint256(argument1)))); } }
function other_function4_1458f18a(int128 argument0, uint8 argument1, uint96 argument2, uint256[] memory free0, uint256 free1) internal { emit Event1_aec29e5b("text 816292914135748158856003520154186311746402432832211769522753866431753799058961423793791037863899822305629331141674217159", address(uint160(uint256(int256(argument0)))), uint8(64), bytes4(uint32(block.timestamp))); }
function function5_ebde5827(Phase argument0, uint8 argument1, address argument2, bytes4 argument3, uint256 free0, uint256 free1, uint256 free2, uint256 free3) public locked { bytes32 local4 = bytes32(uint256(argument1)); bool local5 = (uint256(uint160(argument2)) > 7); if (free0 < 14143788657946359758 && (free1 < 11935607357946956574 || free2 < 1518408540352259588)) { emit Event2_a708f09c(uint256(38303899609769108304628471371316684562963249419825324483661529390871447113377), "text 1711970149162781674406805240274096599645004060175968893966114255634197099444023973715585502041787111772132547027866719347", uint128((uint256(15758578428962161453837605012685269016050845814573315538532502186021022371912) - uint256(0)))); } else { require(free3 != uint256(uint160(msg.sender)), "text 1287371394284599627166499022846804765213102879111952170125441757736102718594272111549214202983610040497463422240443449686"); } }
function function3_7370f5a7(uint256 free0, uint256 free1, uint256[] memory free2) public locked {  inner_function3_7370f5a7(free0, free1, free2); }
function inner_function3_7370f5a7(uint256 free0, uint256 free1, uint256[] memory free2) internal { uint128 local0 = uint128(uint256(uint160(var1))); uint64 local1 = uint64(uint256(uint160(var1))); uint8 local2 = uint8(uint256(local1)); int256 local3 = int256(uint256(local1)); uint256 local4 = uint256(3); uint8 local5 = uint8(uint256(local1)); address local6 = address(uint160(uint256(keccak256(abi.encode((local4 >> uint256(48316904136854631329002449365305643186620499182811815699844954833057956469983)), uint256(46587429272530685857462004162552219522996565055704630493963189731389641036660)))))); uint128 local7 = uint128(local4); require(free0 > 4899217170953911682, "text 110"); require(free1 != local4, "text 129"); for (uint256 i = 0; i < free2.length; i++) { emit Event0_22e72b15(); } }
function function8_5ebb923a(int8 argument0, int24 argument1, address argument2) public { uint256 local3 = uint256(uint160(var1)); ICallee(var1).notify0(uint256(uint160(argument2))); }
function function0_e0a5fcd0(int128 argument0) public view returns (bytes16) { return (bytes16(uint128(var0[bytes32(uint256(int256(argument0)))][uint256(int256(argument0))]))); }
function function7_7df9119a(address argument0, uint112 argument1, uint24 argument2, uint8 argument3, string memory free0, uint256 free1) public { address local4 = var1; uint64 local5 = uint64(uint256(argument2)); uint256 local6 = bytes(free0).length; require(free1 > 11694299800143526302, "text 62"); ICallee(argument0).notify0(uint256(local5)); }
}