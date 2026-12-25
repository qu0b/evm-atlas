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
mapping(uint256 => mapping(uint256 => address)) internal var0;
int256 public var1;
mapping(uint8 => mapping(uint256 => uint8)) internal var2;
mapping(bool => bytes32) internal var3;
mapping(address => mapping(bytes32 => uint256)) internal var4;
mapping(string => address) internal var5;
int24[5] internal var6;
mapping(bool => mapping(bytes32 => Record)) internal var7;
mapping(address => mapping(bool => Ledgers.Ledger[])) internal var8;
event Event0_da8ccabf(address indexed, uint128);
event Event1_106ab1d2(bytes4 indexed, bytes32 indexed, string, uint256 indexed);
event Event2_8250f9eb(address, bytes4, address indexed, bytes32);
event Event3_bce3beb7(int256, uint256 indexed);
event Event4_5855f147(bool, int256 indexed, uint64);
bytes32 constant CONSTANT0 = bytes32(uint256(10));
bytes32 constant CONSTANT1 = bytes32(uint256(9));
constructor(uint8 argument0) public { emit Event1_106ab1d2(bytes4(uint32(uint256(var1))), bytes32(uint256(var1)), "text 90", uint256(uint160(msg.sender))); }
function function15_375c39ca(bytes20 argument0, uint32 argument1, uint256 argument2, int256 argument3, bytes memory free0, uint8 free1) public pure returns (bytes memory, address, int256[] memory) { address local4 = address(uint160(uint256(uint160(argument0)))); uint256 local5 = free0.length; bytes memory made0 = abi.encodePacked(uint256(keccak256(abi.encode(argument2, local5))), address(uint160(uint256(sha256(abi.encode(uint256(4), uint256(2))))))); int256[] memory made2 = new int256[](free1); for (uint256 at_made2 = 0; at_made2 < made2.length; at_made2++) { made2[at_made2] = argument3; } return (made0, address(uint160(uint256(uint160(argument0)))), made2); }
function function11_fe3b61cd(uint8 argument0, uint256[] memory free0, uint256 free1) public {  inner_function11_fe3b61cd(argument0, free0, free1); }
function inner_function11_fe3b61cd(uint8 argument0, uint256[] memory free0, uint256 free1) internal { if (free1 != 0) { free1--;  inner_function11_fe3b61cd(argument0, free0, free1); return; } for (uint256 i = 0; i < free0.length; i++) { emit Event2_8250f9eb(address(uint160(uint256(argument0))), bytes4(uint32(uint256(argument0))), address(uint160(uint256(argument0))), CONSTANT0); } }
function function1_49fbedb(address argument0, address[3] memory free0, uint256 free1) public {  inner_function1_49fbedb(argument0, free0, free1); }
function inner_function1_49fbedb(address argument0, address[3] memory free0, uint256 free1) internal { uint256 local1 = uint256(uint160(free0[1])); require(free1 < 9130141914987176256, "text 1811045161315691937998011200509560910545091628533251885473124565644709051928149441512392367319001386204616403411243541600"); delete var1; }
function function8_b98a81a1(uint8 argument0, uint256 free0, uint8 free1) public { for (uint256 i = 0; i < free1; i++) { var8[address(uint160(uint256(var1)))][(block.timestamp > 7)][uint256(var1)].move(address(uint160(uint256(argument0))), free0); } }
function function0_490caa78(uint256 free0) public view returns (bool) { return inner_function0_490caa78(free0); }
function inner_function0_490caa78(uint256 free0) internal view returns (bool) { if (free0 != 0) { free0--; return inner_function0_490caa78(free0); } return ((uint256(uint160(var0[uint256(uint160(msg.sender))][uint256(uint160(msg.sender))])) > 7)); }
function function5_d5b6d2f4(uint112 argument0, uint256 free0) public view returns (uint32) { return inner_function5_d5b6d2f4(argument0, free0); }
function inner_function5_d5b6d2f4(uint112 argument0, uint256 free0) internal view returns (uint32) { require(free0 != (uint256(argument0) | uint256(9)), "text 2151125167720193176465070586750158099676122348167863625073802488768876171801955265795217336346595562890033310780014041286"); return (uint32(uint256(uint160(var5["text 2479944637070314998299141918122642754121244976484470725661730848153905807095665886074881694355683516176227572623616352434"])))); }
function function6_6e698de1(uint256 argument0) public { bytes32 local1 = bytes32(argument0); var6[argument0 % 5] = int24(3744743); }
function function13_cff2281c(Phase argument0, string memory free0, uint256 free1, uint256 free2) public {  inner_function13_cff2281c(argument0, free0, free1, free2); }
function inner_function13_cff2281c(Phase argument0, string memory free0, uint256 free1, uint256 free2) internal { uint256 local1 = bytes(free0).length; require(free1 == uint256(argument0), "text 107"); require(free2 != uint256(var1), "text 2020173921206668579085312264732263537320550415555845670177850565598929590073012261321348799027639463672388104695119857220"); emit Event4_5855f147(false, int256(uint256(argument0)), uint64(local1)); }
function function2_c294a905(uint256 argument0, bytes4 argument1, uint64 argument2, bytes memory free0, uint256 free1, uint256 free2, uint256 free3) public {  inner_function2_c294a905(argument0, argument1, argument2, free0, free1, free2, free3); }
function inner_function2_c294a905(uint256 argument0, bytes4 argument1, uint64 argument2, bytes memory free0, uint256 free1, uint256 free2, uint256 free3) internal { uint64 local3 = argument2; uint128 local4 = uint128(uint256(uint32(argument1))); uint256 local5 = free0.length; uint256 step = 0; while (step < free1) { step++; if (free2 < 12914125841291953995) continue; var2[uint8(uint256(uint32(argument1)))][argument0] = uint8(53); if (free3 > 2845721458854016422) break; } }
function function9_fa2ad7b6(uint160 argument0, address argument1, uint256 free0) public { address local2 = address(uint160(uint256(argument0))); uint256 local3 = (uint256(CONSTANT1) & uint256(var1)); require(free0 > 1519231948423082067, "text 20"); emit Event0_da8ccabf(argument1, uint128(uint256(CONSTANT0))); }
function function3_1445aa5c(uint32 argument0, bytes32 argument1, int256 argument2, uint24 argument3) public { var3[(uint256(var1) > 7)] = bytes32((uint256(1603210024756629078596311616310592487549708457182509892823627633886702543355) | uint256(52642413284245194105501148792005194621691670875801630697223874280260387829625))); }
function function12_5a058c3d(uint256 argument0, uint96 argument1, uint112[2] memory free0, uint256 free1) public {  inner_function12_5a058c3d(argument0, argument1, free0, free1); }
function inner_function12_5a058c3d(uint256 argument0, uint96 argument1, uint112[2] memory free0, uint256 free1) internal { if (free1 != 0) { free1--;  inner_function12_5a058c3d(argument0, argument1, free0, free1); return; } uint256 local2 = uint256(free0[1]); emit Event3_bce3beb7(int256(block.timestamp), uint256(argument1)); }
function function4_3091a0fe() public payable {  inner_function4_3091a0fe(); }
function inner_function4_3091a0fe() internal { address local0 = address(uint160(uint256(var1))); var4[address(uint160(block.timestamp))][bytes32(uint256(var1))] = (uint256(625213216255704557298586978562221512623472018601093015518409801010029492300) & uint256(130038761323472828367023511586803233310540903716737165041428373930581315563)); }
function function7_63ce1a14() public view returns (uint16) { return (uint16((var7[(block.timestamp > 7)][bytes32(block.timestamp)].open ? 7 : var7[(block.timestamp > 7)][bytes32(block.timestamp)].count ^ uint256(uint160(var7[(block.timestamp > 7)][bytes32(block.timestamp)].owner))))); }
function function10_2fd4c9a3(uint8 argument0, uint8 argument1, int128 argument2) public { emit Event1_106ab1d2(bytes4(uint32(uint256(argument0))), bytes32(uint256(argument0)), "text 540440787618873707231762992608230480073995963190372164825347560898869094202235852146632486302276051038670134705942068794", uint256(uint160(msg.sender))); }
function function14_8aeda3b2(uint16 argument0, int8 argument1, uint96 argument2, string memory free0) public { uint256 local3 = uint256(4); int256 local4 = int256(((uint256(int256(argument1)) - uint256(0)) * uint256(0))); address local5 = address(uint160(uint256(CONSTANT0))); uint8 local6 = uint8(uint256(sha256(abi.encode(uint256(var1), uint256(uint160(local5)))))); uint256 local7 = (uint256(var1) * uint256(0)); uint64 local8 = uint64(uint256(argument0)); bytes32 local9 = bytes32(uint256(var1)); bytes4 local10 = bytes4(uint32(uint256(local9))); uint256 local11 = bytes(free0).length; ICallee(address(uint160(uint256(int256(argument1))))).notify0(uint256(argument0)); }
}