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
struct Namespace0 { mapping(uint256 => address) var8; mapping(address => uint256) var9; bool[] var10; }
bytes32 private constant Namespace0_SLOT = 0xc2cc28ad207fe2a46abc982f6ac33b6534975ef811a822a477a5f6bb28a11d00;
function namespace0() private pure returns (Namespace0 storage s) { bytes32 slot = Namespace0_SLOT; assembly { s.slot := slot } }
uint128[] internal var0;
mapping(uint8 => mapping(address => Sets.Set)) internal var1;
mapping(bool => string) public var2;
Sets.Set internal var3;
mapping(address => mapping(uint256 => address)) internal var4;
address internal var5;
mapping(uint8 => address[]) internal var6;
Sets.Set internal var7;
event Event0_3b944546(int24);
event Event1_2ecd3f7b(int24 indexed, bytes32 indexed);
event Event2_7aecc144(string, uint8, int256, uint256);
event Event3_9b9880f(int24, address indexed, uint8 indexed);
event Event4_4289940d(bool, uint256, address, bytes4);
error Error0_a14e2b7f(uint8);
uint256 immutable IMMUTABLE0 = uint256(12);
uint256 immutable IMMUTABLE1 = uint256(13);
address immutable IMMUTABLE2 = address(uint160(4207118614906858916507750481099311449267621912));
bool internal lock;
modifier locked() { require(lock == false, "locked"); lock = true; _; lock = false; }
constructor(bytes32 argument0) public { emit Event0_3b944546(int24(int256(uint256(argument0)))); }
function function3_9d4f5cd8(bytes32 argument0, string calldata argument1, string calldata free0, uint256 free1) public view returns (uint256) { return inner_function3_9d4f5cd8(argument0, argument1, free0, free1); }
function inner_function3_9d4f5cd8(bytes32 argument0, string calldata argument1, string calldata free0, uint256 free1) internal view returns (uint256) { bytes32 local2 = bytes32(uint256(2)); address local3 = address(uint160((uint256(local2) - uint256(0)))); bytes4 local4 = bytes4(uint32((uint256(local2) - uint256(0)))); uint64 local5 = uint64(uint256(local2)); uint256 local6 = uint256(local5); int24 local7 = int24(int256(uint256(keccak256(abi.encode((uint256(argument0) & uint256(5)), local6))))); int256 local8 = int256(uint256(int256(local7))); bool local9 = (uint256(uint160(local3)) > 7); uint256 local10 = bytes(free0).length; if (free1 != IMMUTABLE0) revert Error0_a14e2b7f(uint8(uint256(keccak256(abi.encode(uint256(10), uint256(51570672978218565930932047720382721989118357071736407543359991433919066432540)))))); return (var3.rank(argument0)); }
function function19_5d2db65e(uint8 argument0, uint96 argument1, uint64 argument2) public pure returns (bytes4, bytes memory) { bytes memory made1 = abi.encodePacked(uint256(argument0), address(uint160(uint256(argument2)))); return (bytes4(uint32(uint256(argument1))), made1); }
function function20_39f77d6a(uint256 free0) public pure returns (int256) { function(uint256) internal pure returns (int256) target = inner_function20_39f77d6a; if (free0 < 6619267838683484939) target = other_function20_39f77d6a; return target(free0); }
function inner_function20_39f77d6a(uint256 free0) internal pure returns (int256) { uint128 local0 = uint128(((uint256(17548246188713436880634194595133221453709847013909917683990322668113160771981) * uint256(0)) ^ (uint256(7) & uint256(3917190893749967153018251695706591592357281378800337231109579784827166758742)))); address local1 = address(uint160(uint256(local0))); return (int256(uint256(uint160(local1)))); }
function other_function20_39f77d6a(uint256 free0) internal pure returns (int256) { return (int256(((uint256(16486600184798675765497641293208736295818836545676699703376820999731384440609) ^ uint256(45848462903594290931790002502390621363573803279205895972725952702952818365530)) + uint256(0)))); }
function function2_3b4a4883(uint256 free0, uint256 free1, uint8 free2) public locked { require(free0 != var3.rank(bytes32(block.timestamp)), "text 263026217897971746624501861919072831618890341066146958420279244680918885452532110387521276248379920906697629344738866784"); if (free1 != var7.rank(bytes32(IMMUTABLE0))) revert Error0_a14e2b7f(uint8(var3.rank(bytes32(IMMUTABLE0)))); for (uint256 i = 0; i < free2; i++) { var2[(var3.rank(bytes32(uint256(uint160(var5)))) > 7)] = "text 2191210390413975211527960093320646045694753814814149570017891110989829592038538099164184412390942769948140469025020924392"; } }
function function0_816945a7(bool argument0, address argument1, uint24 argument2, uint256 free0, uint256 free1) public { uint128 local3 = uint128(uint256(uint160(argument1))); if (free0 == uint256(argument2)) revert Error0_a14e2b7f(uint8(IMMUTABLE0)); if (free1 > 16806783217947636944) revert Error0_a14e2b7f(uint8((uint256(2) * uint256(0)))); var0[uint256(uint160(argument1))] = uint128(uint256(argument0 ? 1 : 0)); }
function function15_4a2f608e(uint32 argument0, bytes4 argument1, uint256 free0) public {  inner_function15_4a2f608e(argument0, argument1, free0); }
function inner_function15_4a2f608e(uint32 argument0, bytes4 argument1, uint256 free0) internal { uint64 local2 = uint64(uint256(argument0)); address local3 = address(uint160(IMMUTABLE0)); if (free0 != uint256(uint160(local3))) revert Error0_a14e2b7f(uint8(uint256(uint32(argument1)))); emit Event4_4289940d((uint256(argument0) > 7), uint256(uint160(local3)), address(uint160((uint256(uint160(local3)) ^ uint256(uint32(argument1))))), bytes4(uint32(uint256(uint160(local3))))); }
function function16_6ba25f9c(int8 argument0, uint16 argument1, bytes20 argument2, uint256 free0, uint256 free1, uint256 free2, uint256 free3) public view { function(int8, uint16, bytes20, uint256, uint256, uint256, uint256) internal view target = inner_function16_6ba25f9c; if (free3 != var3.rank(bytes32(uint256(int256(argument0))))) target = other_function16_6ba25f9c;  target(argument0, argument1, argument2, free0, free1, free2, free3); }
function inner_function16_6ba25f9c(int8 argument0, uint16 argument1, bytes20 argument2, uint256 free0, uint256 free1, uint256 free2, uint256 free3) internal view { uint64 local3 = uint64(IMMUTABLE1); if (free0 > 3656921206847219690) revert Error0_a14e2b7f(uint8((uint256(37159384520501317505589308193387787827044962292031491216837356645463072858516) * uint256(0)))); if (free1 < 27124642611676328) revert Error0_a14e2b7f(uint8(6)); try ICallee(address(uint160(uint256(uint160(argument2))))).peek() returns (uint256) { if ((var7.rank(bytes32(block.timestamp)) > 7)) revert Error0_a14e2b7f(uint8(uint256(argument1))); } catch { if (free2 == uint256(argument1)) revert Error0_a14e2b7f(uint8(uint256(int256(argument0)))); } }
function other_function16_6ba25f9c(int8 argument0, uint16 argument1, bytes20 argument2, uint256 free0, uint256 free1, uint256 free2, uint256 free3) internal view { if ((uint256(uint160(msg.sender)) > 7)) revert Error0_a14e2b7f(uint8(block.timestamp)); }
function function17_888b1615(int8 argument0, uint24 argument1, uint8 free0) public { bytes32 local2 = bytes32(uint256(argument1)); address local3 = address(uint160(IMMUTABLE0)); for (uint256 i = 0; i < free0; i++) { ICallee(address(uint160(var3.rank(bytes32(var7.rank(bytes32(uint256(int256(argument0))))))))).notify1(uint256(local2)); } }
function function18_d846cb51(uint256 free0) public { unchecked { if (free0 == IMMUTABLE1) revert Error0_a14e2b7f(uint8(uint256(uint160(var5)))); ICallee(address(uint160(var7.rank(bytes32(var7.rank(bytes32(uint256(uint160(var5))))))))).notify0(IMMUTABLE1); } }
function function14_a086361f(uint8 argument0, uint256 argument1, bytes4 argument2, bytes4 argument3, uint256 free0, uint256 free1) public { require(free0 < 6616249498813619112, "text 2069416947746639933494568607415181636828851853154260248265630376288471490749206882779153854460765764255953871368456795887"); require(free1 > 14854671147930332188, "text 1793905496919336932602538951692274304892627511171754573776527734451101433299078021484496666866318174813679181998564154086"); emit Event3_9b9880f(int24(int256(argument1)), address(uint160(var3.rank(bytes32(uint256(uint32(argument2)))))), uint8(uint256(keccak256(abi.encode(uint256(9), uint256(argument0)))))); }
function function8_9d15a2b9(bytes[2] memory free0, uint256 free1, uint256[] memory free2, uint256 free3) public payable {  inner_function8_9d15a2b9(free0, free1, free2, free3); }
function inner_function8_9d15a2b9(bytes[2] memory free0, uint256 free1, uint256[] memory free2, uint256 free3) internal { if (free3 != 0) { free3--;  inner_function8_9d15a2b9(free0, free1, free2, free3); } uint256 local0 = free0[1].length; if (free1 < 8800879823779936777) revert Error0_a14e2b7f(uint8(msg.value)); for (uint256 i = 0; i < free2.length; i++) { namespace0().var8[uint256(uint160(msg.sender))] = address(uint160(local0)); } }
function function7_567bf831(uint256 argument0, uint256 free0, uint256 free1) public payable { function(uint256, uint256, uint256) internal target = inner_function7_567bf831; if (free1 > 15288224102347783672) target = other_function7_567bf831;  target(argument0, free0, free1); }
function inner_function7_567bf831(uint256 argument0, uint256 free0, uint256 free1) internal { require(free0 == argument0, "text 2093172873070213065363121777888662519470610616016456175150608321981645580100148903198820865382325757354933678446414438246"); var7.add(bytes32(argument0)); }
function other_function7_567bf831(uint256 argument0, uint256 free0, uint256 free1) internal { var7.remove(bytes32(argument0)); }
function function13_71c74094(uint32 argument0, bytes32 argument1, uint256 argument2, int256 argument3) public {  inner_function13_71c74094(argument0, argument1, argument2, argument3); }
function inner_function13_71c74094(uint32 argument0, bytes32 argument1, uint256 argument2, int256 argument3) internal { unchecked { uint128 local4 = uint128(argument2); emit Event2_7aecc144("text 1651252292075487421115581182850600714718764796782766842304596441765312174868662128109563983639552114479917997077293023276", uint8((uint256(argument3) - argument2)), int256(argument2), argument2); } }
function function11_ac0ac062(uint256 argument0, uint64 argument1, uint256 free0) public { uint64 local2 = argument1; require(free0 == uint256(argument1), "text 801981298049113069177790376331661687438276974691889753695870717016094930162973934896512601356962342580207898993236077666"); emit Event0_3b944546(int24(int256(uint256(local2)))); }
function function21_d8ea1014(uint64 argument0, uint256 free0, Note[] memory free1) public pure returns (uint64) { return inner_function21_d8ea1014(argument0, free0, free1); }
function inner_function21_d8ea1014(uint64 argument0, uint256 free0, Note[] memory free1) internal pure returns (uint64) { if (free0 < 12255740402454895333) revert Error0_a14e2b7f(uint8(uint256(argument0))); return (uint64(free1[uint256(argument0) % 5].tags.length)); }
function function9_3510f983(bytes calldata free0, uint256 free1, uint8 free2) public { uint64 local0 = uint64(uint256(uint160(msg.sender))); int256 local1 = int256(uint256(local0)); uint256 local2 = free0.length; if (free1 == var7.rank(bytes32(uint256(uint160(var5))))) revert Error0_a14e2b7f(uint8(uint256(local0))); for (uint256 i = 0; i < free2; i++) { namespace0().var9[var5] = uint256(local0); } }
function function10_ee5de6dd(address[] memory free0, uint256 free1) public { uint8 local0 = uint8((var3.rank(bytes32(block.timestamp)) ^ uint256(uint160(IMMUTABLE2)))); uint256 local1 = uint256(43263156900811718188960376269590047879219448077778290383567919510279518060541); bool local2 = (uint256(uint160(var5)) > 7); bool local3 = local2; bytes32 local4 = bytes32(uint256(3)); address local5 = address(uint160(uint256(local0))); uint128 local6 = uint128(uint256(local2 ? 1 : 0)); bytes4 local7 = bytes4(uint32(local1)); uint256 local8 = free0.length; try ICallee(address(uint160(block.timestamp))).peek() returns (uint256) { namespace0().var10.push(local2); } catch { if (free1 > 18148276639452034835) revert Error0_a14e2b7f(local0); } }
function function22_f587a88e(string memory argument0, bytes32 argument1, uint128 argument2, uint64 argument3, uint256 free0, uint256 free1, Note[] calldata free2) public pure returns (int24) { return inner_function22_f587a88e(argument0, argument1, argument2, argument3, free0, free1, free2); }
function inner_function22_f587a88e(string memory argument0, bytes32 argument1, uint128 argument2, uint64 argument3, uint256 free0, uint256 free1, Note[] calldata free2) internal pure returns (int24) { bytes4 local4 = bytes4(uint32((uint256(argument3) | (uint256(3353880116777469352424521754379913292803418509670585381784800910386833741624) - uint256(0))))); uint8 local5 = uint8((uint256(argument3) | (uint256(34554721061080864681496054071126669965164901075165240936212139042777599940491) >> uint256(argument3)))); if (free0 < 5714205770514265570) revert Error0_a14e2b7f(uint8(55)); if (free1 != uint256(uint32(local4))) revert Error0_a14e2b7f(uint8((uint256(2) + uint256(0)))); return (int24(int256(free2[uint256(uint32(local4)) % 9].tags.length))); }
function function6_c93f8c08(uint96 argument0, bytes1 argument1, Record[] memory free0) public { uint256 local2 = free0.length; delete var6[uint8(IMMUTABLE0)][uint256(argument0)]; }
function function1_deb605d5(uint128 argument0, bool[] calldata free0, uint256 free1, uint256 free2) public { bytes4 local1 = bytes4(uint32(uint256(uint160(var5)))); uint256 local2 = free0.length; if (free1 < 14945206912854302456) revert Error0_a14e2b7f(uint8(uint256(uint32(local1)))); require(free2 > 16900210471177143521, "text 141"); var1[uint8(uint256(argument0))][address(uint160(uint256(argument0)))].remove(bytes32(uint256(argument0))); }
function function12_a6368d90(uint256 free0, uint256 free1, uint256[] calldata free2, uint256 free3) public {  inner_function12_a6368d90(free0, free1, free2, free3); }
function inner_function12_a6368d90(uint256 free0, uint256 free1, uint256[] calldata free2, uint256 free3) internal { if (free3 != 0) { free3--;  inner_function12_a6368d90(free0, free1, free2, free3); return; } address local0 = address(uint160((uint256(uint160(IMMUTABLE2)) ^ IMMUTABLE0))); address local1 = address(uint160(((uint256(6) & uint256(8)) + uint256(0)))); require(free0 > 9313618750208794340, "text 89"); require(free1 == uint256(uint160(IMMUTABLE2)), "text 2149322748866631744553481030656058276447647493791558478082931948410076793798477204954283980475994765144862816669770532096"); for (uint256 i = 0; i < free2.length; i++) { emit Event1_2ecd3f7b(int24(int256(uint256(uint160(local1)))), bytes32(uint256(uint160(local0)))); } }
function function5_8d56102c(address argument0, uint16 argument1, uint64 argument2) public view returns (bytes1) { return (bytes1(uint8(uint256(uint160(var5))))); }
function function4_b38dffee(Record[] memory free0, uint256 free1, uint256 free2) public view returns (uint64) { uint256 local0 = free0.length; if (free1 < 11432959990562165056) revert Error0_a14e2b7f(uint8((uint256(22988174099251420668368302569311245431976363783506486029624757847766839812537) - uint256(0)))); if (free2 == local0) revert Error0_a14e2b7f(uint8((local0 + uint256(0)))); return (uint64(uint256(uint160(var4[address(uint160(block.timestamp))][IMMUTABLE0])))); }
}