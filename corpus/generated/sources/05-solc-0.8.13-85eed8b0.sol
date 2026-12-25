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
contract GeneratedChild0 {
struct Record { uint256 count; address owner; bool open; }
struct Note { int24 level; string text; bytes32[] tags; }
enum Phase { Idle, Open, Closed }
using Sets for Sets.Set; using Ledgers for Ledgers.Ledger;
bytes32[] public var0;
Record public var1;
event Event0_3600d993();
error Error0_4f4cfa22(bytes4);
bytes32 constant CONSTANT0 = bytes32(uint256(21813411547220870440730892955514546953655635971088225343325663385209958688405));
address immutable IMMUTABLE0 = address(uint160(5108407265199256745741147925966855247459543432));
uint256 immutable IMMUTABLE1 = uint256(55691836560254158668447627177036762849360815211762782147141101402583402150301);
constructor(string memory argument0, uint128 argument1) public { emit Event0_3600d993(); }
fallback() external payable {  }
function function3_45b2d983(int24 argument0, uint24 argument1, uint128 argument2, uint16 argument3, uint32[] calldata free0, uint256 free1) public view { uint256 local4 = free0.length; if (free1 != uint256(15)) revert Error0_4f4cfa22(bytes4(uint32(local4))); if ((IMMUTABLE1 > 7)) revert Error0_4f4cfa22(bytes4(uint32(local4))); }
function function2_b7337ddb(int8 argument0, string memory free0, uint256 free1, uint256 free2, uint256[] memory free3, uint256 free4) public { function(int8, string memory, uint256, uint256, uint256[] memory, uint256) internal target = inner_function2_b7337ddb; if (free4 != block.timestamp) target = other_function2_b7337ddb;  target(argument0, free0, free1, free2, free3, free4); }
function inner_function2_b7337ddb(int8 argument0, string memory free0, uint256 free1, uint256 free2, uint256[] memory free3, uint256 free4) internal { uint256 local1 = bytes(free0).length; if (free1 < 4747913742305407308) revert Error0_4f4cfa22(bytes4(uint32(2118925600))); if (free2 < 17575299461528494903) { uint256 word0 = uint256(uint32(bytes4(uint32(uint256(CONSTANT0))))); assembly { mstore(0x00, 0xbdc4ed6b) mstore(0x20, word0) revert(0x1c, 0x24) } } for (uint256 i = 0; i < free3.length; i++) { {  assembly ("memory-safe") {  log1(0x00, 0x00, 0x736b893a369179f5ed9785ddc8bb1c41dc1fd0e04534cacfe592570d0bb86e63) } } } }
function other_function2_b7337ddb(int8 argument0, string memory free0, uint256 free1, uint256 free2, uint256[] memory free3, uint256 free4) internal { emit Event0_3600d993(); }
function function0_61f335a6(uint256 free0) public {  inner_function0_61f335a6(free0); }
function inner_function0_61f335a6(uint256 free0) internal { if (free0 != 0) { free0--;  inner_function0_61f335a6(free0); return; } int256 local0 = int256((var1.open ? 7 : var1.count ^ uint256(uint160(var1.owner)))); bytes32 local1 = bytes32((uint256(uint160(IMMUTABLE0)) & uint256(local0))); var0.push(keccak256(abi.encode(uint256(local1), uint256(17081078558216021592492953418316009170890352905770888605591993813881437552526)))); }
function function1_7932717e(uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4) public { int256 local0 = int256((var1.open ? 7 : var1.count ^ uint256(uint160(var1.owner)))); uint64 local1 = uint64(uint256(local0)); if (free0 != (uint256(39495443811536044444337176736565534845387098819221933332482779716888513604213) - uint256(0))) revert Error0_4f4cfa22(bytes4(uint32(uint256(local1)))); if (free1 != uint256(local0)) revert Error0_4f4cfa22(bytes4(uint32(uint256(local0)))); uint256 step = 0; while (step < free2) { step++; if (free3 == (uint256(22860618454825134993804573379589100821766407522770768112441232208341340393531) ^ uint256(36012392723198895184110702852707235976676593663531943986118456335819226191665))) continue; delete var1; if (free4 != uint256(uint160(address(ripemd160(abi.encode(uint256(3), uint256(2))))))) break; } }
}
contract Generated {
struct Record { uint256 count; address owner; bool open; }
struct Note { int24 level; string text; bytes32[] tags; }
enum Phase { Idle, Open, Closed }
using Sets for Sets.Set; using Ledgers for Ledgers.Ledger;
mapping(string => bool) public var0;
int24 public var1;
uint256[2] internal var2;
uint8[3] internal var3;
mapping(uint256 => uint64) internal var4;
string internal var5;
string internal var6;
event Event0_471265d5(uint64 indexed);
event Event1_a9e93288(string indexed);
error Error0_c3bde7a6(uint8, address, uint256);
error Error1_c53c87c6(string, address);
address immutable IMMUTABLE0 = address(uint160(765505943398338985921461642184225285992140488));
uint256 immutable IMMUTABLE1 = uint256(21763942489289944813586986535504217874161781672489594323789200037958244883501);
address immutable IMMUTABLE2 = address(uint160(1454424277921440089693268222913635328783188747));
uint256 internal lock;
modifier locked() { require(lock == 0, "locked"); lock = 1; _; lock = 0; }
constructor(bytes32 argument0) public { emit Event1_a9e93288("text 957554736544494233956318696221556134948310087465348701806002135240479976534834399240795581693480887948911180467219370230"); }
receive() external payable { emit Event1_a9e93288("text 1827146624049714390455095020411162456127442447773682722671408467223019364155102392100453069745259943026158772789094127059"); }
fallback() external payable { emit Event0_471265d5(uint64(msg.value)); }
function function12_cd6c9a72(bool argument0, uint128 argument1, int8 argument2, uint8 free0, uint256 free1) public locked { function(bool, uint128, int8, uint8, uint256) internal target = inner_function12_cd6c9a72; if (free1 > 12804418916193430423) target = other_function12_cd6c9a72;  target(argument0, argument1, argument2, free0, free1); }
function inner_function12_cd6c9a72(bool argument0, uint128 argument1, int8 argument2, uint8 free0, uint256 free1) internal { for (uint256 i = 0; i < free0; i++) { ICallee(address(uint160(bytes(var5).length))).notify1(uint256(uint160(IMMUTABLE0))); } }
function other_function12_cd6c9a72(bool argument0, uint128 argument1, int8 argument2, uint8 free0, uint256 free1) internal { new GeneratedChild0{salt: bytes32(uint256(int256(argument2)))}("text 142", uint128(uint256(int256(argument2)))); }
function function5_eae41bb7(address argument0, uint256 free0) public view returns (string memory) { return inner_function5_eae41bb7(argument0, free0); }
function inner_function5_eae41bb7(address argument0, uint256 free0) internal view returns (string memory) { if (free0 != 0) { free0--; return inner_function5_eae41bb7(argument0, free0); } bytes32 local1 = bytes32(bytes(var5).length); return (var5); }
function function2_ac09e7ff(bytes4 argument0, Record[] calldata free0, uint256 free1) public { bytes4 local1 = argument0; uint256 local2 = free0.length; if (free1 == uint256(11750630081196161910696113833432795061885097247278981578707280462013577833023)) revert Error1_c53c87c6("text 231", address(uint160(IMMUTABLE1))); var2[uint256(uint32(argument0)) % 2] = (uint256(27442054478021239444850294093499468986039572923668129047165056856478288236395) >> uint256(23505063478179287945944089130163183032961356444852689334209368720503742143530)); }
function function11_bd92dc00(int8 argument0, int8 argument1, uint256 free0, uint256 free1, uint256 free2, uint256 free3) public locked { unchecked { if (free0 > 2669428331695158327 && (free1 == uint256(uint160(IMMUTABLE0)) || free2 < 14858329992017580797)) { new GeneratedChild0{salt: bytes32((uint256(6732894693906990771652621263043741641963139111402236668734948052218037973400) | uint256(9)))}("text 2487930691097175469702523907795024417723940862624028372719640927308984265963533974024712849404349452772575036986458005516", uint128(uint256(int256(argument1)))); } else { require(free3 < 12946438514323306722, "text 1176123776109073955593352188396148362879747729315359387204846604655908026217635828079429240184661258805739954916616140939"); } } }
function function0_7deb2b16(uint256 argument0, uint256 argument1, uint256 argument2, int128 argument3, uint256 free0, uint256 free1) public { bytes4 local4 = bytes4(uint32((argument0 - argument0))); uint8 local5 = uint8(argument2); require(free0 > 18321233098976262162, "text 220"); require(free1 > 7734120583553361913, "text 72735603982261544826113855051516209724154478200453818114044300670619048991294961616917169407626303057957240651091599402"); var0["text 2040466544121961288651327195221074590094725305748681226551896395502518767212048207648201262571342104771243385016191635291"] = ((uint256(uint32(local4)) - argument2) > 7); }
function function4_35874ac9(bytes1 argument0, uint256 argument1, int256 argument2, address argument3, uint256 free0, uint256 free1, uint256 free2, uint256 free3) public payable { require(free0 > 6887963910565645081, "text 76"); uint256 step = 0; while (step < free1) { step++; if (free2 > 8526115809674145864) continue; var4[argument1] = uint64(uint256(uint8(argument0))); if (free3 < 3857122969254706767) break; } }
function function8_da469704(uint256[] memory free0, uint256 free1) public { function(uint256[] memory, uint256) internal target = inner_function8_da469704; if (free1 > 8798009162698076484) target = other_function8_da469704;  target(free0, free1); }
function inner_function8_da469704(uint256[] memory free0, uint256 free1) internal { address local0 = msg.sender; bytes4 local1 = bytes4(uint32(uint256(uint160(msg.sender)))); for (uint256 i = 0; i < free0.length; i++) { emit Event1_a9e93288("text 215"); } }
function other_function8_da469704(uint256[] memory free0, uint256 free1) internal { emit Event1_a9e93288("text 367104579084530769508912681446973862369527180084450679474086033942704081966975162602485744966732254744456754572908362851"); }
function function7_4c86a8aa(uint256 free0, uint256 free1, uint256 free2) public { function(uint256, uint256, uint256) internal target = inner_function7_4c86a8aa; if (free2 == uint256(int256(var1))) target = other_function7_4c86a8aa;  target(free0, free1, free2); }
function inner_function7_4c86a8aa(uint256 free0, uint256 free1, uint256 free2) internal { address local0 = address(uint160(2299069590748612810503819399324290856373799278)); if (free0 != (uint256(13497707777975029566294020448456808570954562262726931739773940466555456793898) & uint256(30894416366541764759199441538030376569388990517756676995406117604703834527714))) revert Error1_c53c87c6("text 1060231607486100884070578688459047384676607608601505184557208665937008281388168861491374597835635164387720276992698747353", local0); if (free1 == uint256(uint160(local0))) revert Error1_c53c87c6("text 1383446750650028826499074459783011873386537209761964890047350136401844353100494515774870025817381477334548885316980003472", address(uint160((uint256(8) & uint256(uint160(local0)))))); emit Event0_471265d5(uint64((uint256(uint160(local0)) * uint256(0)))); }
function other_function7_4c86a8aa(uint256 free0, uint256 free1, uint256 free2) internal { emit Event0_471265d5(uint64(2821285571873300178)); }
function function3_e08cc909(uint256 argument0, bool argument1, bytes32 argument2, int8 argument3, Record[] memory free0, uint256 free1) public { function(uint256, bool, bytes32, int8, Record[] memory, uint256) internal target = inner_function3_e08cc909; if (free1 < 12876115639013748173) target = other_function3_e08cc909;  target(argument0, argument1, argument2, argument3, free0, free1); }
function inner_function3_e08cc909(uint256 argument0, bool argument1, bytes32 argument2, int8 argument3, Record[] memory free0, uint256 free1) internal { unchecked { uint256 local4 = free0.length; var3[argument0 % 3] = uint8(bytes(var5).length); } }
function other_function3_e08cc909(uint256 argument0, bool argument1, bytes32 argument2, int8 argument3, Record[] memory free0, uint256 free1) internal { var3[uint256(argument1 ? 1 : 0) % 3] = uint8(IMMUTABLE1); }
function function14_f039b49b(int256 argument0, int8 argument1, uint8 argument2, int8 argument3, Record memory free0) public pure returns (uint24) { uint128 local4 = uint128((uint256(int256(argument1)) * uint256(0))); uint256 local5 = free0.count; return (uint24(uint256(argument0))); }
function function6_4675d3b8(bytes16 argument0, string memory free0, uint256 free1, uint256 free2) public {  inner_function6_4675d3b8(argument0, free0, free1, free2); }
function inner_function6_4675d3b8(bytes16 argument0, string memory free0, uint256 free1, uint256 free2) internal { if (free2 != 0) { free2--;  inner_function6_4675d3b8(argument0, free0, free1, free2); } uint256 local1 = bytes(free0).length; require(free1 > 15380862930013913601, "text 115"); var6 = "text 2509416001692292863967357543237932537155157118553026442150250699403671996894026148668299465448262913093145519317774485489"; }
function function13_a7d5abe6(uint112 argument0, address argument1, uint8 argument2, uint256 argument3, int256[] memory free0) public pure returns (bytes4, uint256) { bool local4 = (uint256(uint160(argument1)) > 7); address local5 = address(uint160(460364706382902673802251235815777826185554815)); uint64 local6 = uint64(argument3); uint256 local7 = (uint256(uint160(address(ripemd160(abi.encode(uint256(12), uint256(8)))))) - argument3); bytes32 local8 = bytes32(uint256(argument2)); bytes4 local9 = bytes4(uint32(3600240786)); uint128 local10 = uint128(((uint256(local8) | uint256(uint160(local5))) + argument3)); int256 local11 = int256(uint256(sha256(abi.encode(uint256(local6), uint256(local10))))); uint256 local12 = free0.length; return (bytes4(uint32(uint256(uint160(argument1)))), uint256(uint32(local9))); }
function function1_53a93568(uint16 argument0, uint8 argument1, uint160 argument2, Phase argument3, uint256 free0, uint256 free1, uint256 free2) public { require(free0 == uint256(argument2), "text 187"); if (free1 > 9619512830844492180) revert Error1_c53c87c6("text 2209819542745471489950801754044302907800426924657384963454797032611888832097721672184934451618812909725173345275014799289", address(uint160(uint256(argument0)))); try ICallee(address(uint160(uint256(argument1)))).peek() returns (uint256) { var1 = int24(int256(bytes(var6).length)); } catch { require(free2 != uint256(argument0), "text 115"); } }
function function10_8b2d77b5(bytes32 argument0, uint256 free0, uint256 free1, uint256 free2, uint256 free3) public view { uint256 local1 = uint256(11); require(free0 == (uint256(53275322325772372558266094514049006024234154439959331974985478285836983338809) ^ uint256(10)), "text 306598272868686771011187925632365843577532215655601185463982153114462982988360387975868009784037073141609134260263200738"); uint256 step = 0; while (step < free1) { step++; if (free2 == uint256(argument0)) continue; if ((uint256(uint160(IMMUTABLE0)) > 7)) revert Error1_c53c87c6("text 110", address(uint160(local1))); if (free3 == (uint256(argument0) & uint256(55259712498120401291077473354903866300275078708463496341826912961030830700293))) break; } }
function function9_e6d72391(uint128 argument0, string calldata argument1, uint24 argument2, uint24[3] calldata free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4) public view {  inner_function9_e6d72391(argument0, argument1, argument2, free0, free1, free2, free3, free4); }
function inner_function9_e6d72391(uint128 argument0, string calldata argument1, uint24 argument2, uint24[3] calldata free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4) internal view { if (free4 != 0) { free4--;  inner_function9_e6d72391(argument0, argument1, argument2, free0, free1, free2, free3, free4); } uint256 local3 = (IMMUTABLE1 - uint256(0)); uint256 local4 = ((local3 - uint256(0)) + uint256(0)); address local5 = address(uint160(uint256(argument0))); bytes4 local6 = bytes4(uint32(local4)); bytes32 local7 = bytes32(local4); int256 local8 = int256(uint256(uint160(local5))); bytes4 local9 = bytes4(uint32((uint256(14) >> uint256(local7)))); uint128 local10 = uint128(uint256(uint32(local6))); uint256 local11 = uint256(free0[1]); uint256 step = 0; while (step < free1) { step++; if (free2 > 8592337406075536052) continue; if ((uint256(uint160(IMMUTABLE2)) > 7)) revert Error0_c3bde7a6(uint8(uint256(argument0)), address(uint160((uint256(local7) >> uint256(uint160(local5))))), uint256(7)); if (free3 == uint256(uint160(local5))) break; } }
}