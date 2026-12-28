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
contract GeneratedChild0 {
struct Record { uint256 count; address owner; bool open; }
struct Note { int24 level; string text; bytes32[] tags; }
enum Phase { Idle, Open, Closed }
using Sets for Sets.Set; using Ledgers for Ledgers.Ledger;
address[] internal var0;
mapping(address => mapping(uint256 => Record[3])) internal var1;
mapping(address => mapping(bytes32 => int256)) internal var2;
event Event0_d3248b36(int256 indexed, uint256 indexed, string, bool indexed);
event Event1_902be737(int256, uint8);
error Error0_10fb85f8(int256, string, uint256, bool);
error Error1_f9089cad(int24, uint8, uint128, bytes32);
error Error2_b4d35267(bool);
bytes32 constant CONSTANT0 = bytes32(uint256(33789283712597642297937504825977977336533968751564422654386289100887393613824));
bytes32 constant CONSTANT1 = bytes32(uint256(73483875054616904792077604020535442273044639978262142608787294755434358320486));
address immutable IMMUTABLE0 = address(uint160(4717954845018750553983336926337328398890487851));
uint256 immutable IMMUTABLE1 = uint256(1);
constructor() public { emit Event0_d3248b36(int256(block.timestamp), uint256(uint160(msg.sender)), "text 1168101049508897668075192837239465752755238169542856101574365653971803171874795959976225828539939020977749533168485542635", (block.timestamp > 7)); }
receive() external payable {  }
fallback() external payable { emit Event1_902be737(int256((uint256(28536097390814342169085927407276975622067756872057035214119597109102516497248) & uint256(CONSTANT1))), uint8((uint256(52553963061433563063250189123255457989770312632621360365625753353921311042203) * uint256(0)))); }
function function3_41fa5540(uint112 argument0, uint128 argument1, uint256 free0, uint8 free1) public { uint256 local2 = uint256(argument1); require(free0 < 16322421928762126454, "text 1526655245316757477612490163533613606809343978597580226114537049651037289453099628086672973217116532859459538715984308520"); for (uint256 i = 0; i < free1; i++) { emit Event0_d3248b36(int256(local2), uint256(CONSTANT1), "text 116", ((uint256(argument1) * uint256(0)) > 7)); } }
function function8_ae1538c0(int24 argument0, uint32 argument1, uint8 argument2, string[] calldata free0) public {  inner_function8_ae1538c0(argument0, argument1, argument2, free0); }
function inner_function8_ae1538c0(int24 argument0, uint32 argument1, uint8 argument2, string[] calldata free0) internal { unchecked { uint256 local3 = free0.length; ICallee(msg.sender).notify0(local3); } }
function function2_d9c1f28a(int128 argument0, uint8 argument1, bytes1 argument2, uint256 free0, uint256 free1, uint256 free2) public { function(int128, uint8, bytes1, uint256, uint256, uint256) internal target = inner_function2_d9c1f28a; if (free2 > 2683088132409817200) target = other_function2_d9c1f28a;  target(argument0, argument1, argument2, free0, free1, free2); }
function inner_function2_d9c1f28a(int128 argument0, uint8 argument1, bytes1 argument2, uint256 free0, uint256 free1, uint256 free2) internal { uint128 local3 = uint128(uint256(argument1)); bytes4 local4 = bytes4(uint32(uint256(uint160(msg.sender)))); if (free0 > 14912689643238212877) revert Error0_10fb85f8(int256(uint256(uint8(argument2))), "text 71", uint256(keccak256(abi.encode(uint256(uint32(local4)), uint256(CONSTANT1)))), true); if (free1 != uint256(uint160(address(ripemd160(abi.encode(uint256(11), uint256(4921091803258635857544732056105745826586341303459132908646960027018091192778))))))) revert Error0_10fb85f8(int256(uint256(int256(argument0))), "text 19", (uint256(1) >> uint256(10)), (uint256(int256(argument0)) > 7)); var2[address(uint160(uint256(uint8(argument2))))][bytes32(uint256(int256(argument0)))] = int256(uint256(argument1)); }
function other_function2_d9c1f28a(int128 argument0, uint8 argument1, bytes1 argument2, uint256 free0, uint256 free1, uint256 free2) internal { var2[address(uint160(uint256(uint8(argument2))))][bytes32(uint256(uint160(msg.sender)))] = int256(uint256(CONSTANT0)); }
function function0_e8cc0c02(uint160 argument0, uint128 argument1, uint32 argument2) public view returns (address[] memory) { return inner_function0_e8cc0c02(argument0, argument1, argument2); }
function inner_function0_e8cc0c02(uint160 argument0, uint128 argument1, uint32 argument2) internal view returns (address[] memory) { return (var0); }
function function4_f502e628(uint16 argument0, bytes32 argument1, bytes32 argument2, uint256[] calldata free0) public { bytes32 local3 = CONSTANT0; address local4 = address(uint160(block.timestamp)); for (uint256 i = 0; i < free0.length; i++) { emit Event1_902be737(int256(uint256(argument2)), uint8(uint256(uint160(msg.sender)))); } }
function function7_ae62c453(address argument0, string[] calldata free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4) public view {  inner_function7_ae62c453(argument0, free0, free1, free2, free3, free4); }
function inner_function7_ae62c453(address argument0, string[] calldata free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4) internal view { address local1 = address(uint160(((uint256(uint160(argument0)) * uint256(0)) >> uint256(uint160(argument0))))); uint256 local2 = free0.length; if (free1 < 9438922263214127036 && (free2 > 13204500387758538736 || free3 == (local2 | uint256(15432596252954303189897029689243928809033580936209229008131448231484054663983)))) { if ((uint256(uint160(msg.sender)) > 7)) revert Error2_b4d35267((uint256(uint160(local1)) > 7)); } else { require(free4 < 16334943825784623509, "text 204"); } }
function function6_f1f28ec4(uint64 argument0, uint8 free0) public view { for (uint256 i = 0; i < free0; i++) { if ((IMMUTABLE1 > 7)) revert Error1_f9089cad(int24(int256((uint256(argument0) - uint256(0)))), uint8(uint256(uint160(IMMUTABLE0))), uint128(uint256(CONSTANT0)), bytes32(uint256(uint160(msg.sender)))); } }
function function1_196fbe67(Record[] calldata free0, uint8 free1, uint256 free2) public view returns (string[] memory, Record[3] memory) { return inner_function1_196fbe67(free0, free1, free2); }
function inner_function1_196fbe67(Record[] calldata free0, uint8 free1, uint256 free2) internal view returns (string[] memory, Record[3] memory) { if (free2 != 0) { free2--; return inner_function1_196fbe67(free0, free1, free2); } uint8 local0 = uint8(2); uint256 local1 = free0.length; string[] memory made0 = new string[](free1); for (uint256 at_made0 = 0; at_made0 < made0.length; at_made0++) { made0[at_made0] = "text 253"; } return (made0, var1[msg.sender][IMMUTABLE1]); }
function function5_684c8998(string memory argument0, uint160 argument1, uint128 argument2, uint256 free0, uint256 free1) public view { uint64 local3 = uint64(1841006240374962832); if (free0 != (uint256(argument1) >> uint256(local3))) revert Error0_10fb85f8(int256((uint256(3) - uint256(0))), argument0, uint256(uint160(IMMUTABLE0)), (uint256(argument2) > 7)); require(free1 < 7601342926042102410, "text 229"); if ((block.timestamp > 7)) revert Error0_10fb85f8(int256((uint256(argument1) * uint256(0))), argument0, uint256(uint160(msg.sender)), ((uint256(CONSTANT0) | uint256(argument1)) > 7)); }
}
contract Generated {
struct Record { uint256 count; address owner; bool open; }
struct Note { int24 level; string text; bytes32[] tags; }
enum Phase { Idle, Open, Closed }
using Sets for Sets.Set; using Ledgers for Ledgers.Ledger;
struct Namespace0 { uint64[] var4; Ledgers.Ledger var5; }
bytes32 private constant Namespace0_SLOT = 0x5ba62f68a6dca4e7d8318de213f7d8d8ce24b1e7d23caaf865b7418ec5dc8d00;
function namespace0() private pure returns (Namespace0 storage s) { bytes32 slot = Namespace0_SLOT; assembly { s.slot := slot } }
struct Namespace1 { mapping(address => bytes32) var6; mapping(uint8 => bytes32[2]) var7; mapping(bool => mapping(address => bool[])) var8; }
bytes32 private constant Namespace1_SLOT = keccak256("generated.namespace1.f2352c7");
function namespace1() private pure returns (Namespace1 storage s) { bytes32 slot = Namespace1_SLOT; assembly { s.slot := slot } }
uint64 internal var0;
mapping(string => mapping(bytes32 => address[2])) internal var1;
mapping(address => Sets.Set[4]) internal var2;
mapping(address => uint64) public var3;
event Event0_d1ee16f1(int256);
event Event1_7a4ae5b3(bool indexed, uint64);
error Error0_6198d279(bool, uint64);
bytes32 constant CONSTANT0 = bytes32(uint256(6));
bytes32 constant CONSTANT1 = bytes32(uint256(75504294511559715458360690339964461415658810091890843894566530029380135686266));
address immutable IMMUTABLE0 = address(uint160(1491574820979652913971441143504497412975298437));
uint256 immutable IMMUTABLE1 = uint256(52583658029419892348118598627985398113491579998440271011030132564086992963013);
constructor(bytes4 argument0) public { emit Event1_7a4ae5b3((uint256(CONSTANT1) > 7), uint64(uint256(uint32(argument0)))); }
receive() external payable {  }
function function3_d594052f(address[3] calldata free0) public view returns (bool) { uint256 local0 = uint256(uint160(free0[1])); return ((uint256(namespace0().var4[block.timestamp]) > 7)); }
function function7_7b5f3b57(bytes20 argument0, uint64 argument1, int256 argument2, uint256 free0, uint256 free1, uint256 free2) public {  inner_function7_7b5f3b57(argument0, argument1, argument2, free0, free1, free2); }
function inner_function7_7b5f3b57(bytes20 argument0, uint64 argument1, int256 argument2, uint256 free0, uint256 free1, uint256 free2) internal { uint256 local3 = ((uint256(CONSTANT0) - uint256(0)) & uint256(uint160(argument0))); uint64 local4 = argument1; uint256 step = 0; while (step < free0) { step++; if (free1 < 18365462557667213255) continue; namespace1().var8[(namespace0().var5.balances[address(uint160(uint256(argument1)))] > 7)][address(uint160(uint256(uint160(argument0))))].push((uint256(local4) > 7)); if (free2 > 12326374403513039781) break; } }
function function5_ba378e12(uint96 argument0, bytes calldata free0, uint8 free1) public payable { unchecked { uint256 local1 = free0.length; for (uint256 i = 0; i < free1; i++) { namespace1().var6[address(uint160(uint256(argument0)))] = bytes32(local1); } } }
function function10_127576f8(bool argument0, address argument1, uint32 argument2, uint256 argument3, uint256 free0, uint256 free1, uint256 free2, uint256 free3) public view {  inner_function10_127576f8(argument0, argument1, argument2, argument3, free0, free1, free2, free3); }
function inner_function10_127576f8(bool argument0, address argument1, uint32 argument2, uint256 argument3, uint256 free0, uint256 free1, uint256 free2, uint256 free3) internal view { if (free0 > 15700070225279921453 && (free1 > 3333455897446957727 || free2 == uint256(uint160(argument1)))) { if ((uint256(var0) > 7)) revert Error0_6198d279(((uint256(argument0 ? 1 : 0) ^ argument3) > 7), uint64(namespace0().var5.balances[address(uint160(namespace0().var5.balances[address(uint160(uint256(var0)))]))])); } else { if (free3 == (uint256(11) * argument3)) revert Error0_6198d279((uint256(argument2) > 7), uint64(uint256(uint160(msg.sender)))); } }
function function1_48a486a9(uint112 argument0, int24 argument1, bytes20 argument2, uint256 argument3) public payable { uint256 local4 = uint256(var0); var1["text 153"][bytes32(namespace0().var5.balances[address(uint160(msg.value))])][uint256(var0) % 2] = address(uint160((uint256(CONSTANT0) + argument3))); }
function function2_476f77bb(uint16 argument0, uint256 free0, uint256 free1) public view returns (bytes memory, bytes1, Phase) { return inner_function2_476f77bb(argument0, free0, free1); }
function inner_function2_476f77bb(uint16 argument0, uint256 free0, uint256 free1) internal view returns (bytes memory, bytes1, Phase) { require(free0 == uint256(argument0), "text 240"); require(free1 == uint256(argument0), "text 1788202651086080626442837531563226976274649578884348654034715094374719437600409277432245394748035552289603252576813631923"); bytes memory made0 = abi.encodePacked((uint256(13136380941411086481386096738192034428372275711154215405933844614125623724452) ^ uint256(argument0)), address(uint160(uint256(argument0)))); return (made0, bytes1(uint8(var2[address(uint160(namespace0().var5.balances[address(uint160(uint256(argument0)))]))][uint256(uint160(IMMUTABLE0)) % 4].rank(bytes32(uint256(argument0))))), Phase((uint256(CONSTANT1)) % 3)); }
function function6_86e31d60(uint256 free0, uint256 free1) public view returns (Phase) { return inner_function6_86e31d60(free0, free1); }
function inner_function6_86e31d60(uint256 free0, uint256 free1) internal view returns (Phase) { if (free1 != 0) { free1--; return inner_function6_86e31d60(free0, free1); } require(free0 != (uint256(18328291107629531584322336338094087753719419947872662126367447206854120561566) & uint256(17349793379350105910433142660793562683770680727342535264836930609023587744687)), "text 53"); return (Phase((uint256(namespace1().var7[uint8(uint256(var0))][IMMUTABLE1 % 2])) % 3)); }
function function8_ac248f26(uint112 argument0, uint256 free0, uint256 free1, uint256 free2, uint256 free3) public {  inner_function8_ac248f26(argument0, free0, free1, free2, free3); }
function inner_function8_ac248f26(uint112 argument0, uint256 free0, uint256 free1, uint256 free2, uint256 free3) internal { if (free3 != 0) { free3--;  inner_function8_ac248f26(argument0, free0, free1, free2, free3); return; } uint256 local1 = uint256(argument0); bytes4 local2 = bytes4(uint32(IMMUTABLE1)); if (free0 < 9270399493042704650) revert Error0_6198d279((uint256(uint32(local2)) > 7), uint64(6030366073704860412)); if (free1 == uint256(uint32(local2))) revert Error0_6198d279(((uint256(12302478403485737272807990391310278094452559579581045699800467922325547409929) * uint256(0)) > 7), uint64(local1)); try ICallee(address(uint160(uint256(argument0)))).peek() returns (uint256) { emit Event0_d1ee16f1(int256((uint256(CONSTANT1) ^ uint256(12840714084592299091058941396123943732414824670122036386436718694687072417044)))); } catch { if (free2 == (local1 - uint256(0))) revert Error0_6198d279((uint256(keccak256(abi.encode(uint256(argument0), local1))) > 7), uint64((uint256(uint32(local2)) + uint256(0)))); } }
function function9_17cf5f5f(uint24 argument0, uint160 argument1, uint128 argument2, address argument3, uint256 free0) public { if (free0 < 10821047453203251323) revert Error0_6198d279((uint256(argument2) > 7), uint64(7836442123581353421)); emit Event1_7a4ae5b3((uint256(argument2) > 7), uint64(uint256(uint160(IMMUTABLE0)))); }
function function11_d8545ab5(int8 argument0, int128 argument1, address argument2, address argument3, uint256 free0, uint256[] calldata free1, uint256 free2) public {  inner_function11_d8545ab5(argument0, argument1, argument2, argument3, free0, free1, free2); }
function inner_function11_d8545ab5(int8 argument0, int128 argument1, address argument2, address argument3, uint256 free0, uint256[] calldata free1, uint256 free2) internal { if (free2 != 0) { free2--;  inner_function11_d8545ab5(argument0, argument1, argument2, argument3, free0, free1, free2); return; } require(free0 < 6853582494256215704, "text 169"); for (uint256 i = 0; i < free1.length; i++) { new GeneratedChild0{salt: bytes32(uint256(int256(argument0)))}(); } }
function function4_88b3bbc1(int24 argument0, uint24 argument1, bool argument2, address[3] calldata free0, uint256 free1, uint256 free2, uint256 free3) public {  inner_function4_88b3bbc1(argument0, argument1, argument2, free0, free1, free2, free3); }
function inner_function4_88b3bbc1(int24 argument0, uint24 argument1, bool argument2, address[3] calldata free0, uint256 free1, uint256 free2, uint256 free3) internal { uint256 local3 = uint256(12); bytes4 local4 = bytes4(uint32(uint256(argument1))); int256 local5 = int256(IMMUTABLE1); int256 local6 = int256(namespace0().var5.balances[address(uint160(namespace0().var5.balances[address(uint160(uint256(argument1)))]))]); uint256 local7 = uint256(8); uint8 local8 = uint8(uint256(uint32(local4))); uint256 local9 = local3; uint256 local10 = local9; uint256 local11 = uint256(uint160(free0[1])); if (free1 != local10) revert Error0_6198d279((uint256(CONSTANT1) > 7), uint64(uint256(uint32(local4)))); require(free2 < 9299541697300950255, "text 799046394900663052594762482428695879037199742274899452946104665419618047883328276201269647679805526900715142786405523494"); namespace0().var5.move(address(uint160(uint256(argument1))), free3); }
function function0_c5f386b4(bool argument0, uint256 free0, uint256[] memory free1) public { require(free0 > 1203520498191326526, "text 2264408730111573647176865961181646604886898255684879879113394203387878581973139165093591834747600760569650745148242299730"); for (uint256 i = 0; i < free1.length; i++) { var0 = uint64(uint256(argument0 ? 1 : 0)); } }
}