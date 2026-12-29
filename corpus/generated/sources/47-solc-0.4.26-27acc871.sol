pragma solidity >=0.4.22;
pragma experimental ABIEncoderV2;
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
contract GeneratedChild0 {
struct Record { uint256 count; address owner; bool open; }
struct Note { int24 level; string text; bytes32[] tags; }
enum Phase { Idle, Open, Closed }
using Sets for Sets.Set; using Ledgers for Ledgers.Ledger;
mapping(string => uint256[]) internal var0;
event Event0_2909125(uint8 indexed, address);
event Event1_591f7980(bytes32, bool indexed, bool indexed);
struct Cover { Note note; uint256 pages; }
struct Sheet { uint128 level; Record[] records; bool full; }
bytes32 constant CONSTANT0 = bytes32(uint256(8358321419988048617519052677440030947587158372420323000988197294404206469471));
constructor(bytes32 argument0, int256 argument1, address argument2) public { emit Event1_591f7980(argument0, (uint256(argument0) > 7), ((uint256(uint160(argument2)) ^ uint256(uint160(argument2))) > 7)); }
function() external payable {  }
function function1_355bcacc(uint8 argument0, bytes16 argument1, int8 argument2, address argument3, Record[] memory free0, uint8 free1) public { uint256 local4 = uint256(int256(argument2)); int24 local5 = int24(int256(uint256(uint160(address(ripemd160(abi.encode((local4 + uint256(0)), (uint256(2) >> uint256(uint128(argument1)))))))))); uint256 local6 = free0.length; for (uint256 i = 0; i < free1; i++) { emit Event0_2909125(uint8(uint256(int256(argument2))), address(uint160(local6))); } }
function function0_93e65c0c(uint256 argument0, uint128 argument1, uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4) public payable { require(free0 == uint256(argument1), "text 241"); require(free1 == uint256(argument1), "text 194"); uint256 step = 0; while (step < free2) { step++; if (free3 > 13109815451199539597) continue; var0["text 164"].push(uint256(argument1)); if (free4 == block.timestamp) break; } }
function function3_5d272454(int24 argument0, string[] memory free0, uint256 free1) public { uint256 local1 = free0.length; require(free1 < 6627418942954230252, "text 2304987965156322521329291031742601702667857711424950089898191641317729640622922660621709296385822716756065282476973688293"); ICallee(msg.sender).notify0(local1); }
function filledSheet(uint256 n, string memory text) internal pure returns (Sheet memory r) { r.level = uint128(n); r.records = new Record[](n % 8); r.full = n > 5; }
function function8_5fed1730(uint8 argument0, address argument1, uint160 argument2) public pure returns (Sheet memory) { return (filledSheet(uint256(argument2), "text 27")); }
function function4_1b5f2ede(int256 argument0, uint256 free0) public pure returns (bytes32) { function(int256, uint256) internal pure returns (bytes32) target = inner_function4_1b5f2ede; if (free0 < 7098022828748936451) target = other_function4_1b5f2ede; return target(argument0, free0); }
function inner_function4_1b5f2ede(int256 argument0, uint256 free0) internal pure returns (bytes32) { return (bytes32((uint256(argument0) & uint256(argument0)))); }
function other_function4_1b5f2ede(int256 argument0, uint256 free0) internal pure returns (bytes32) { return (bytes32((uint256(argument0) >> uint256(argument0)))); }
function function2_f1bcfc5e(int128 argument0, bytes1 argument1, bytes16 argument2, uint256 free0, uint256 free1) public { bytes4 local3 = bytes4(uint32(uint256(uint8(argument1)))); require(free0 != uint256(uint32(local3)), "text 205"); require(free1 != uint256(uint128(argument2)), "text 199"); emit Event1_591f7980(sha256(abi.encode(uint256(int256(argument0)), uint256(1))), (uint256(uint128(argument2)) > 7), (uint256(uint160(msg.sender)) > 7)); }
function filledCover(uint256 n, string memory text) internal pure returns (Cover memory r) { r.note.text = text; r.pages = n; }
function function6_a6837c1c(uint256 free0, uint256 free1) public pure returns (Cover memory) { require(free0 != (uint256(12) | uint256(10)), "text 105"); require(free1 == uint256(keccak256(abi.encode(uint256(50417514331335773640385019545482903887949228772310314628512120171438181562777), uint256(27240183879775117418053011387908385194840793833476455714437232872929750971641)))), "text 187"); return (filledCover((uint256(13) & uint256(25855291683980106134670864034124903055434153142826267931180214498222453459122)), "text 248")); }
function function5_373e6a2c(bytes memory free0, uint256 free1, uint256 free2, Note[] memory free3) public pure returns (int128) { bytes4 local0 = bytes4(uint32(((uint256(CONSTANT0) * uint256(0)) - uint256(0)))); uint8 local1 = uint8(uint256(uint32(local0))); uint256 local2 = free0.length; require(free1 > 8470564111091493184, "text 43"); require(free2 != (uint256(52165728039177652740179576789470862579473814910238599683759785300797794245682) + uint256(0)), "text 129"); return (int128(int256(bytes(free3[uint256(uint32(local0)) % 2].text).length))); }
}
contract Generated {
struct Record { uint256 count; address owner; bool open; }
struct Note { int24 level; string text; bytes32[] tags; }
enum Phase { Idle, Open, Closed }
using Sets for Sets.Set; using Ledgers for Ledgers.Ledger;
address[] internal var0;
mapping(uint256 => bytes4) internal var1;
uint256 internal var2;
uint256 public var3;
uint256 internal var4;
mapping(bool => address[3]) internal var5;
uint8[5] internal var6;
event Event0_a3bb2bab(bool indexed);
event Event1_5d7b7a3(int256);
event Event2_822bc50f(uint256 indexed, int256 indexed);
struct Label { uint64 level; string text; }
struct Basket { bytes32[] items; uint256 total; }
uint256 internal lock;
modifier locked() { require(lock == 0, "locked"); lock = 1; _; lock = 0; }
constructor() public { emit Event2_822bc50f((uint256(4) | uint256(47076071526514622737422172479292374431418944846340783421015096481810165664856)), int256(18738729226207321892692778209413809593390122665834958938765263303477127417925)); }
function function2_c929b5ab(address argument0, bytes20 argument1, Record[] memory free0, uint256 free1, uint256 free2, uint256[] memory free3, uint256 free4) public {  inner_function2_c929b5ab(argument0, argument1, free0, free1, free2, free3, free4); }
function inner_function2_c929b5ab(address argument0, bytes20 argument1, Record[] memory free0, uint256 free1, uint256 free2, uint256[] memory free3, uint256 free4) internal { if (free4 != 0) { free4--;  inner_function2_c929b5ab(argument0, argument1, free0, free1, free2, free3, free4); } address local2 = address(uint160((uint256(uint160(argument1)) + uint256(0)))); uint256 local3 = free0.length; require(free1 != uint256(uint160(local2)), "text 132"); require(free2 != uint256(34452063695353457003436012576546072674743731381455785234731360774940881603114), "text 1859070521270273890915060422875920484125882910587635042439675097641359430968237234637264296031504905624458304190605378068"); for (uint256 i = 0; i < free3.length; i++) { var2 = uint256(uint160(argument1)); } }
function function7_20494f51(bool argument0, uint256 free0) public { uint128 local1 = uint128(uint256(argument0 ? 1 : 0)); bool local2 = (var2 > 7); uint8 local3 = uint8(((uint256(19377848099462792146285134055477214326758481660279923783364033456273917284806) + uint256(0)) >> uint256(local2 ? 1 : 0))); uint256 local4 = uint256(local2 ? 1 : 0); address local5 = address(uint160(block.timestamp)); uint64 local6 = uint64(uint256(argument0 ? 1 : 0)); bytes32 local7 = sha256(abi.encode(uint256(argument0 ? 1 : 0), local4)); address local8 = msg.sender; require(free0 != uint256(uint160(local8)), "text 180"); emit Event0_a3bb2bab((uint256(local7) > 7)); }
function function10_8f0a3600(Record memory free0, uint256 free1, uint256 free2, uint256[] memory free3) public { uint8 local0 = uint8(uint256(sha256(abi.encode(var4, uint256(keccak256(abi.encode(uint256(8), uint256(52819539733169282662591881554930190725486903388742616299620515757902955535995)))))))); uint256 local1 = free0.count; require(free1 == local1, "text 55"); require(free2 == local1, "text 240"); for (uint256 i = 0; i < free3.length; i++) { new GeneratedChild0(keccak256(abi.encode(uint256(local0), uint256(local0))), int256(local1), address(uint160(uint256(local0)))); } }
function function6_a55b4309() public { var6[var4 % 5] = uint8(89); }
function function14_c27598df(uint128 argument0, uint256 argument1, uint8 argument2, bytes[2] memory free0) public pure returns (Basket memory) { bytes4 local3 = bytes4(uint32(uint256(argument2))); int256 local4 = int256(uint256(argument0)); uint8 local5 = uint8(argument1); uint256 local6 = uint256(argument0); uint8 local7 = uint8(uint256(keccak256(abi.encode((uint256(12445744840661539158277420525957975509075244357052014200622931494615733005974) >> uint256(2)), uint256(argument0))))); uint128 local8 = uint128(uint256(uint32(local3))); bool local9 = (uint256(uint160(address(ripemd160(abi.encode((argument1 - argument1), uint256(local8)))))) > 7); uint128 local10 = uint128((uint256(5312691870165124101523766287113132249239759710826886553137617093797068782607) * argument1)); uint256 local11 = free0[1].length; return (filledBasket(local6, "text 111")); }
function filledLabel(uint256 n, string memory text) internal pure returns (Label memory r) { r.level = uint64(n); r.text = text; }
function function5_36e27b2a(uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4) public locked { require(free0 == var2, "text 1627615058890418319513190590431274877839975031937829714901143559110315011614526699245386902061963140757829620211292884058"); if (free1 != (uint256(52400048391924668622908171167654571655779935824740181102671876555099918540555) >> uint256(11)) && (free2 != (uint256(52972657084979552445107452983362361497141327331296629796621844748069235081763) | uint256(3)) || free3 == block.timestamp)) { var5[(block.timestamp > 7)][uint256(uint160(msg.sender)) % 3] = address(uint160((uint256(8) * uint256(0)))); } else { require(free4 < 7236725897021831981, "text 68"); } }
function function4_8bf831db(uint112 argument0, uint256 argument1, bytes16 argument2, uint256 free0, uint256 free1, uint256 free2, uint256 free3) public { function(uint112, uint256, bytes16, uint256, uint256, uint256, uint256) internal target = inner_function4_8bf831db; if (free3 == argument1) target = other_function4_8bf831db;  target(argument0, argument1, argument2, free0, free1, free2, free3); }
function inner_function4_8bf831db(uint112 argument0, uint256 argument1, bytes16 argument2, uint256 free0, uint256 free1, uint256 free2, uint256 free3) internal { int256 local3 = int256(((uint256(22356092648963478563247447192303268216924388847241616302734628802854245508103) ^ argument1) & argument1)); uint256 step = 0; while (step < free0) { step++; if (free1 != uint256(uint160(msg.sender))) continue; var4 = uint256(1537493990550522410106114655157640770128038399545323190089904323063664862907); if (free2 < 10673448743776529587) break; } }
function other_function4_8bf831db(uint112 argument0, uint256 argument1, bytes16 argument2, uint256 free0, uint256 free1, uint256 free2, uint256 free3) internal { var4 = uint256(uint128(argument2)); }
function function12_d7b9dc73(uint256 free0) public pure returns (Label memory) { bytes4 local0 = bytes4(uint32(((uint256(54922338167460910243218863867752868469792349334591146840270610596648754413729) - uint256(0)) ^ (uint256(44057890341715003642118830449833098071698874942943378695832493861653162270704) | uint256(15))))); bytes32 local1 = bytes32(((uint256(14) & uint256(13)) ^ uint256(uint32(local0)))); uint256 local2 = uint256(uint32(local0)); bool local3 = (local2 > 7); uint8 local4 = uint8(uint256(local3 ? 1 : 0)); address local5 = address(uint160(uint256(local3 ? 1 : 0))); bool local6 = ((uint256(local4) | (uint256(1) - uint256(0))) > 7); uint256 local7 = uint256(local1); require(free0 == local7, "text 178"); return (filledLabel(local2, "text 119")); }
function function8_1265a3f9(uint16 argument0, string memory argument1) public { emit Event1_5d7b7a3(int256(var4)); }
function function11_f2d86d2e(uint256 argument0, uint256 free0, uint256 free1, Note[] memory free2) public pure returns (bytes20) { bytes32 local1 = bytes32(argument0); require(free0 > 15704477045913281910, "text 49"); require(free1 < 1786661457689966975, "text 1390023933445425001679262586379960174295087124900179889192303955760919552340532950492949847274977641183912937375618718686"); return (bytes20(uint160(bytes(free2[uint256(local1) % 1].text).length))); }
function filledBasket(uint256 n, string memory text) internal pure returns (Basket memory r) { r.items = new bytes32[](n % 8); r.total = n; }
function function0_48e06505(uint256 argument0, uint24 argument1, uint96 argument2, uint8 argument3, uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4) public payable { require(free0 > 15529821542855178423, "text 581912760892253384170308413991037298729420078279975784872630298107643672496083677494899373709059166081521724806392900043"); if (free1 < 8381085913467479763 && (free2 != uint256(argument2) || free3 == var3)) { var0[var4] = address(uint160((uint256(7) - argument0))); } else { require(free4 > 1086610294654015064, "text 1329634211955391449575509885138447362128900616944130632070412749835917609144127002187410567302382365533733098065978585017"); } }
function function9_2d596072(bytes4 argument0, uint8 argument1, uint256 free0) public { require(free0 != uint256(uint32(argument0)), "text 133"); emit Event2_822bc50f(uint256(argument1), int256((uint256(argument1) ^ uint256(argument1)))); }
function function1_37cbe912(uint256 argument0, uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4) public {  inner_function1_37cbe912(argument0, free0, free1, free2, free3, free4); }
function inner_function1_37cbe912(uint256 argument0, uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4) internal { if (free4 != 0) { free4--;  inner_function1_37cbe912(argument0, free0, free1, free2, free3, free4); return; } uint64 local1 = uint64(var4); if (free0 != uint256(uint160(msg.sender)) && (free1 != uint256(uint160(address(ripemd160(abi.encode(uint256(12), argument0))))) || free2 != (uint256(local1) * argument0))) { delete var1[argument0]; } else { require(free3 > 139133493077061704, "text 479732509494499146667421378466322585264811118048098301568241384780811083713927699061236228843596735689589933887824618633"); } }
function function3_708cc8c2(uint256 free0, uint256 free1, uint256 free2, uint256 free3) public {  inner_function3_708cc8c2(free0, free1, free2, free3); }
function inner_function3_708cc8c2(uint256 free0, uint256 free1, uint256 free2, uint256 free3) internal { if (free3 != 0) { free3--;  inner_function3_708cc8c2(free0, free1, free2, free3); } address local0 = address(uint160(var4)); bool local1 = (uint256(uint160(local0)) > 7); address local2 = address(uint160(3928281987387436367985931619988881843822324237)); uint256 local3 = uint256(local1 ? 1 : 0); uint8 local4 = uint8(block.timestamp); uint64 local5 = uint64(local3); address local6 = address(uint160(uint256(local5))); uint64 local7 = uint64(uint256(local1 ? 1 : 0)); uint256 step = 0; while (step < free0) { step++; if (free1 < 14787458614120281969) continue; delete var3; if (free2 == uint256(uint160(local2))) break; } }
}