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
struct Namespace0 { int256[] var3; Sets.Set[3] var4; mapping(address => mapping(uint256 => uint8[2])) var5; uint256[4] var6; }
bytes32 private constant Namespace0_SLOT = keccak256("generated.namespace0.41b27a71");
function namespace0() private pure returns (Namespace0 storage s) { bytes32 slot = Namespace0_SLOT; assembly { s.slot := slot } }
mapping(address => mapping(address => Sets.Set)) internal var0;
string internal var1;
mapping(bool => uint256) internal var2;
event Event0_e2623006(uint256, address indexed);
event Event1_452ba054(uint256, uint256, uint256 indexed);
event Event2_81e9840b(address indexed, int256 indexed, uint256 indexed);
error Error0_91ea421a(int24, bytes32);
error Error1_4e1065a5(int256);
error Error2_37a99a69(string, uint256, uint8, int256);
error Error3_63a34f1d(uint256, string, bool, address);
struct Label { uint64 level; string text; }
struct Sheet { uint128 level; Record[] records; bool full; }
uint256 internal lock;
modifier locked() { require(lock == 0, "locked"); lock = 1; _; lock = 0; }
constructor(uint8 argument0, uint64 argument1, bytes32 argument2) public { emit Event2_81e9840b(address(uint160(748319696328231904119348722119028464133106030)), int256(uint256(argument1)), uint256(argument1)); }
receive() external payable {  }
fallback() external payable { emit Event1_452ba054(bytes(var1).length, uint256(uint160(msg.sender)), bytes(var1).length); }
function function6_176da09e(bytes4 argument0, uint128 argument1, uint64 argument2, int8 argument3) public view returns (uint256[4] memory) { return inner_function6_176da09e(argument0, argument1, argument2, argument3); }
function inner_function6_176da09e(bytes4 argument0, uint128 argument1, uint64 argument2, int8 argument3) internal view returns (uint256[4] memory) { return (namespace0().var6); }
function function20_39db8ff4(uint64 argument0, Note calldata free0) public pure returns (Sheet memory) { return inner_function20_39db8ff4(argument0, free0); }
function inner_function20_39db8ff4(uint64 argument0, Note calldata free0) internal pure returns (Sheet memory) { bytes4 local1 = bytes4(uint32(12)); bytes32 local2 = bytes32(uint256(45163405278513952741322606676053819950436735199014493232591632953388582477412)); uint256 local3 = free0.tags.length; return (filledSheet((uint256(1) + uint256(0)), "text 1247528054252265174301040933602880275177959781431161345408740251113798665256912806409495432011293231182166574573025628232")); }
function function17_cd3ab85f(uint256 free0, Note[] calldata free1) public pure returns (uint32) { require(free0 == (uint256(14) >> uint256(13376472969066814514766821935315227963923624277598088882395429413126370433614)), "text 7804362017787907085936451295115312423470046184889667438181018626688019302389305510032177552030436525652515634846492254"); return (uint32(free1[uint256(uint160(address(ripemd160(abi.encode(uint256(0), uint256(9)))))) % 8].tags.length)); }
function function12_350dd477(uint8 argument0, bytes4 argument1, bool argument2, uint256 argument3, uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4, uint256 free5) public view { function(uint8, bytes4, bool, uint256, uint256, uint256, uint256, uint256, uint256, uint256) internal view target = inner_function12_350dd477; if (free5 == argument3) target = other_function12_350dd477;  target(argument0, argument1, argument2, argument3, free0, free1, free2, free3, free4, free5); }
function inner_function12_350dd477(uint8 argument0, bytes4 argument1, bool argument2, uint256 argument3, uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4, uint256 free5) internal view { uint128 local4 = uint128(uint256(uint160(msg.sender))); if (free0 != uint256(local4)) revert Error1_4e1065a5(int256((uint256(argument0) >> uint256(5)))); require(free1 > 2707609444846873276, "text 99"); uint256 step = 0; while (step < free2) { step++; if (free3 < 112667972274862662) continue; if ((bytes(var1).length > 7)) revert Error2_37a99a69("text 247", (uint256(12) + argument3), uint8(uint256(uint32(argument1))), int256(argument3)); if (free4 > 12575423767908532740) break; } }
function other_function12_350dd477(uint8 argument0, bytes4 argument1, bool argument2, uint256 argument3, uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4, uint256 free5) internal view { if ((block.timestamp > 7)) revert Error2_37a99a69("text 1344931994639325409760945691890566168702921927801406814276929980884558074497339102818489730075991946697921350969331969316", uint256(uint32(argument1)), uint8(argument3), int256((uint256(argument2 ? 1 : 0) | uint256(15)))); }
function function4_1f1bd8f3(bytes32 argument0, address argument1, uint128 argument2, uint256 free0, uint256[] memory free1) public locked { address local3 = address(uint160(549547161934702245827686863234749956039035110)); if (free0 != (uint256(argument2) ^ uint256(uint160(local3)))) revert Error2_37a99a69("text 34778326792531809206425933392393232733092960307268114154621377464596585412877440923490505701278316460594397048846157613", uint256(argument0), uint8(uint256(uint160(argument1))), int256(uint256(uint160(local3)))); for (uint256 i = 0; i < free1.length; i++) { namespace0().var4[uint256(argument2) % 3].remove(bytes32(uint256(uint160(argument1)))); } }
function function5_e570d7f4(address argument0, int8 argument1, address argument2, bytes32 argument3, uint256 free0, uint256 free1) public view returns (uint112, uint256) { return inner_function5_e570d7f4(argument0, argument1, argument2, argument3, free0, free1); }
function inner_function5_e570d7f4(address argument0, int8 argument1, address argument2, bytes32 argument3, uint256 free0, uint256 free1) internal view returns (uint112, uint256) { if (free0 > 6218627921771637742) revert Error0_91ea421a(int24(int256(uint256(uint160(argument0)))), bytes32(uint256(uint160(argument0)))); if (free1 != uint256(0)) revert Error3_63a34f1d(uint256(keccak256(abi.encode(uint256(10), uint256(uint160(argument2))))), "text 17477771160627783129201606181406836734706338282542664827833847340166916512061601431041374546196837038857767796978441830", (uint256(int256(argument1)) > 7), address(uint160(uint256(argument3)))); return (uint112(uint256(namespace0().var5[address(uint160(uint256(argument3)))][uint256(argument3)][uint256(uint160(argument0)) % 2])), uint256(uint160(argument2))); }
function function16_f48a8dbd(Note[] memory free0) public pure returns (int128, uint64) { bool local0 = (((uint256(4) ^ uint256(24565872235721524119856693685819733953138953837143586512253181162905585891915)) ^ (uint256(47289591231429265332122483800542816608814736461487456514167956469536634929176) ^ uint256(23574954991719312644637132926497503511494579884542202344594816422495304805708))) > 7); address local1 = address(uint160(uint256(local0 ? 1 : 0))); return (int128(int256(free0[uint256(keccak256(abi.encode(uint256(14), uint256(uint160(local1))))) % 5].tags.length)), uint64(uint256(keccak256(abi.encode(uint256(uint160(local1)), uint256(uint160(local1))))))); }
function filledSheet(uint256 n, string memory text) internal pure returns (Sheet memory r) { r.level = uint128(n); r.records = new Record[](n % 8); r.full = n > 5; }
function function8_5bc24a3f(uint16 argument0, uint128 argument1, string memory free0, uint8 free1) public { unchecked { uint256 local2 = bytes(free0).length; for (uint256 i = 0; i < free1; i++) { emit Event1_452ba054(local2, uint256(argument1), uint256(uint160(msg.sender))); } } }
function function9_d575fc49(uint8 argument0, uint256[] memory free0) public locked { uint64 local1 = uint64(bytes(var1).length); bytes4 local2 = bytes4(uint32((uint256(47901217297546840887749010115658995719119450427339948097191670267671824055062) * uint256(0)))); for (uint256 i = 0; i < free0.length; i++) { emit Event2_81e9840b(address(uint160(1344437020422321335913423498551119771288190440)), int256(uint256(argument0)), uint256(sha256(abi.encode(uint256(argument0), uint256(argument0))))); } }
function filledLabel(uint256 n, string memory text) internal pure returns (Label memory r) { r.level = uint64(n); r.text = text; }
function function18_d4a891e4(uint256 free0) public pure returns (Label memory) { function(uint256) internal pure returns (Label memory) target = inner_function18_d4a891e4; if (free0 > 14888238209108112306) target = other_function18_d4a891e4; return target(free0); }
function inner_function18_d4a891e4(uint256 free0) internal pure returns (Label memory) { return (filledLabel((uint256(11) | uint256(11)), "text 662144380468704671440061557758414722637713557082455082529194571257126609300866004329735719541276265667932378269832355638")); }
function other_function18_d4a891e4(uint256 free0) internal pure returns (Label memory) { return (filledLabel((uint256(14) | uint256(19397596016469252836258993011087810818099346300595427197430182534002061763161)), "text 1434461615567274459895358916630503993338411443753972187926232772589248767216612028152638665706695286607062464528502863165")); }
function function11_c58c4cea(uint8 argument0, uint256 argument1, uint8 argument2, uint256 free0, uint256 free1) public view { function(uint8, uint256, uint8, uint256, uint256) internal view target = inner_function11_c58c4cea; if (free1 != argument1) target = other_function11_c58c4cea;  target(argument0, argument1, argument2, free0, free1); }
function inner_function11_c58c4cea(uint8 argument0, uint256 argument1, uint8 argument2, uint256 free0, uint256 free1) internal view { address local3 = address(uint160(uint256(argument0))); bool local4 = (argument1 > 7); if (free0 == argument1) revert Error0_91ea421a(int24(int256(uint256(argument0))), bytes32(bytes(var1).length)); if ((bytes(var1).length > 7)) revert Error1_4e1065a5(int256(uint256(argument0))); }
function other_function11_c58c4cea(uint8 argument0, uint256 argument1, uint8 argument2, uint256 free0, uint256 free1) internal view { if ((bytes(var1).length > 7)) revert Error1_4e1065a5(int256(uint256(keccak256(abi.encode(uint256(argument0), uint256(30996810381240070554010862677379441396279466975401629359622208635210791333305)))))); }
function function1_3940586b(bytes16 argument0, int128[3] memory free0, uint256 free1) public view returns (string memory) { return inner_function1_3940586b(argument0, free0, free1); }
function inner_function1_3940586b(bytes16 argument0, int128[3] memory free0, uint256 free1) internal view returns (string memory) { int256 local1 = int256((uint256(uint160(address(ripemd160(abi.encode(uint256(uint128(argument0)), uint256(28951029686629282269775253744108013117762015071780516810985706445119671357272)))))) | uint256(uint128(argument0)))); uint64 local2 = uint64(uint256(local1)); int256 local3 = int256(uint256(local2)); uint128 local4 = uint128(uint256(local3)); uint256 local5 = uint256(local1); uint256 local6 = (uint256(keccak256(abi.encode(uint256(local4), local5))) + uint256(0)); int256 local7 = int256(33299140784484978015320007436131288448079871122007262045733997409722728246297); address local8 = address(uint160(bytes(var1).length)); uint256 local9 = uint256(int256(free0[1])); require(free1 != bytes(var1).length, "text 253"); return (var1); }
function function15_b5de789f(bytes1 argument0) public pure returns (uint24) { return inner_function15_b5de789f(argument0); }
function inner_function15_b5de789f(bytes1 argument0) internal pure returns (uint24) { uint128 local1 = uint128((uint256(uint8(argument0)) & uint256(29752027250450018221455573425885832975484479670975345768653285820085522923481))); uint256 local2 = uint256(local1); return (uint24(uint256(uint8(argument0)))); }
function function13_bfb0fe4a(bytes20 argument0, uint256 free0, uint256 free1, uint256 free2, uint256 free3) public view {  inner_function13_bfb0fe4a(argument0, free0, free1, free2, free3); }
function inner_function13_bfb0fe4a(bytes20 argument0, uint256 free0, uint256 free1, uint256 free2, uint256 free3) internal view { uint256 local1 = uint256(uint160(argument0)); bytes32 local2 = bytes32(bytes(var1).length); if (free0 > 10829250640094719089 && (free1 < 12713279297316006133 || free2 != uint256(uint160(address(ripemd160(abi.encode(uint256(uint160(argument0)), local1))))))) { if ((bytes(var1).length > 7)) revert Error3_63a34f1d(uint256(local2), "text 5", ((uint256(uint160(argument0)) | uint256(39977163849058148173666222041046390047305842041316312463290896322951863834771)) > 7), address(uint160(uint256(local2)))); } else { require(free3 != uint256(uint160(argument0)), "text 923379891020942643585224822438049001186302667348975116689638480947240914509038183066766584378251106957418497695340519679"); } }
function function10_cd0a60ad(address argument0, uint256 free0) public view { try ICallee(msg.sender).peek() returns (uint256) { if ((block.timestamp > 7)) revert Error0_91ea421a(int24(int256(uint256(uint160(argument0)))), keccak256(abi.encode(uint256(uint160(argument0)), uint256(uint160(argument0))))); } catch { require(free0 == uint256(uint160(argument0)), "text 124"); } }
function function14_ae94ebff(bytes1 argument0, string calldata free0, uint256 free1, uint8 free2) public {  inner_function14_ae94ebff(argument0, free0, free1, free2); }
function inner_function14_ae94ebff(bytes1 argument0, string calldata free0, uint256 free1, uint8 free2) internal { int24 local1 = int24(int256(uint256(uint8(argument0)))); bytes32 local2 = sha256(abi.encode((uint256(int256(local1)) ^ uint256(12)), uint256(int256(local1)))); uint256 local3 = bytes(free0).length; if (free1 != uint256(uint160(msg.sender))) revert Error1_4e1065a5(int256(7)); for (uint256 i = 0; i < free2; i++) { ICallee(address(uint160(uint256(uint8(argument0))))).notify1(uint256(uint8(argument0))); } }
function function2_f3d4ef1f(int256 argument0) public view returns (address) { return (address(uint160(var2[(uint256(argument0) > 7)]))); }
function function0_dc07bcdd(int24 argument0, bytes32 argument1, bool argument2, uint16 argument3, uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4) public { int24 local4 = int24(int256(uint256(argument3))); bytes32 local5 = bytes32(bytes(var1).length); bool local6 = ((uint256(argument1) ^ uint256(argument3)) > 7); uint256 local7 = uint256(int256(argument0)); bool local8 = false; int256 local9 = int256(uint256(uint160(address(ripemd160(abi.encode(uint256(int256(local4)), bytes(var1).length)))))); uint8 local10 = uint8((uint256(13) ^ uint256(11))); uint128 local11 = uint128((uint256(8) ^ uint256(argument3))); require(free0 > 10023017553971607818, "text 16"); if (free1 == local7 && (free2 != (uint256(5) * uint256(0)) || free3 < 12649393660607310551)) { var0[address(uint160(block.timestamp))][address(uint160(bytes(var1).length))].add(bytes32(uint256(argument3))); } else { if (free4 < 15504311326668718444) revert Error3_63a34f1d(bytes(var1).length, "text 319005254452160961371390772657623813082086194261877986332038649550636447213024049636607831598637279657724650588337823955", argument2, address(uint160(uint256(local10)))); } }
function function3_51a2bf5b(int256 argument0, uint8 argument1, int128 argument2, bool argument3, Record calldata free0, uint256 free1, uint256 free2) public locked { unchecked { uint256 local4 = free0.count; require(free1 == local4, "text 105"); require(free2 != bytes(var1).length, "text 1939341491385820309648467299137843623926316779877570741273760522674057878933045119426087291001395210979746468658769745414"); namespace0().var3.push(int256(uint256(argument3 ? 1 : 0))); } }
function function7_537325cb(Record calldata free0, uint256 free1) public { uint128 local0 = uint128(block.timestamp); uint256 local1 = uint256(local0); uint256 local2 = free0.count; try ICallee(address(uint160(block.timestamp))).peek() returns (uint256) { emit Event0_e2623006(local1, address(uint160(local2))); } catch { if (free1 < 11336517529013181173) revert Error2_37a99a69("text 125", local1, uint8(local1), int256(local1)); } }
}