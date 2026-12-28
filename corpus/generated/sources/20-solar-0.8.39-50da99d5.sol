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
contract GeneratedChild0 layout at 0xcb8 {
struct Record { uint256 count; address owner; bool open; }
struct Note { int24 level; string text; bytes32[] tags; }
enum Phase { Idle, Open, Closed }
using Sets for Sets.Set; using Ledgers for Ledgers.Ledger;
struct Namespace0 { Ledgers.Ledger[5] var1; }
bytes32 private constant Namespace0_SLOT = 0xc2e642528d735f69056457e5de80fd5e7428986d29040f694082651e86f3cd00;
function namespace0() private pure returns (Namespace0 storage s) { bytes32 slot = Namespace0_SLOT; assembly { s.slot := slot } }
mapping(uint256 => string) internal var0;
event Event0_690f31c6();
event Event1_64f2045e(address indexed, int256, address, address);
error Error0_2cb5b69b(address, uint8, address);
error Error1_fd91a06e();
address immutable IMMUTABLE0 = address(uint160(2102453042124957026500513025905425624712455808));
address immutable IMMUTABLE1 = address(uint160(1823381642861927133459987509215007840725824182));
constructor(int24 argument0, uint8 argument1) public { emit Event0_690f31c6(); }
receive() external payable {  }
function function7_c9c9163(uint256 free0, uint256 free1, uint256 free2) public { uint256 local0 = (uint256(uint160(msg.sender)) * uint256(0)); uint256 step = 0; while (step < free0) { step++; if (free1 < 6555832861551450655) continue; ICallee(address(uint160(block.timestamp))).notify0(local0); if (free2 > 11214681526358296435) break; } }
function function2_a3b3a315(address argument0, Phase argument1) public { uint256 local2 = uint256(uint160(argument0)); emit Event0_690f31c6(); }
function function6_7ce28aef(int256 argument0) public { bool local1 = (uint256(uint160(IMMUTABLE1)) > 7); address local2 = address(uint160(uint256(argument0))); ICallee(IMMUTABLE0).notify0(uint256(uint160(local2))); }
function function8_77c55db3(Note memory free0, uint256 free1, uint256 free2, uint8 free3) public pure returns (Record[] memory, bytes[2] memory, uint128) { bytes4 local0 = bytes4(uint32(((uint256(56441652181353477652176346822788459277796321995879317947795696221086184437773) | uint256(5)) & (uint256(46678211520237134369356623079403057932070154709187152618769698974085615691039) & uint256(17387361900179872563697898060745323334251084848328996517899051337821589926399))))); uint256 local1 = free0.tags.length; if (free1 < 17835753097583449003) revert Error0_2cb5b69b(address(uint160(uint256(uint32(local0)))), uint8(local1), address(uint160(uint256(uint32(local0))))); if (free2 == (local1 >> uint256(uint32(local0)))) revert Error0_2cb5b69b(address(uint160(uint256(keccak256(abi.encode(uint256(5), local1))))), uint8(uint256(uint32(local0))), address(uint160(local1))); Record[] memory made0 = new Record[](free3); for (uint256 at_made0 = 0; at_made0 < made0.length; at_made0++) { made0[at_made0] = Record(uint256(uint32(local0)), address(uint160(3223387509558331910860841352973977447286593642)), (uint256(uint32(local0)) > 7)); } bytes[2] memory made1; made1[(uint256(15) ^ local1) % 2] = abi.encode(uint256(uint32(local0)), address(uint160(local1))); made1[0] = abi.encode((uint256(48138694430182045487184416431399720100459817458674577542185842904122167096181) + uint256(0)), address(uint160((uint256(uint32(local0)) ^ uint256(1))))); return (made0, made1, uint128(local1)); }
function function3_613827fe(bytes32 argument0, uint256[] memory free0) public { int24 local1 = int24(int256(uint256(keccak256(abi.encode(uint256(argument0), uint256(argument0)))))); for (uint256 i = 0; i < free0.length; i++) { emit Event1_64f2045e(address(uint160(uint256(int256(local1)))), int256(7), address(uint160(uint256(int256(local1)))), address(uint160(block.timestamp))); } }
function function0_f584b1d(address argument0, bytes4 argument1, uint8 free0) public { uint8 local2 = uint8((uint256(sha256(abi.encode(uint256(54934185220178118715653040033848676258958156849517079157585645404731000717895), uint256(uint32(argument1))))) + uint256(0))); bytes4 local3 = bytes4(uint32(uint256(local2))); for (uint256 i = 0; i < free0; i++) { var0[block.timestamp] = "text 90"; } }
function function1_cff4a2de(uint112 argument0, uint64 argument1, bytes1 argument2, uint160 argument3, uint256 free0, uint256 free1, uint8 free2, uint256 free3, uint256 free4) public payable { function(uint112, uint64, bytes1, uint160, uint256, uint256, uint8, uint256, uint256) internal target = inner_function1_cff4a2de; if (free3 != (uint256(10) >> uint256(9))) target = other_function1_cff4a2de;  target(argument0, argument1, argument2, argument3, free0, free1, free2, free3, free4); }
function inner_function1_cff4a2de(uint112 argument0, uint64 argument1, bytes1 argument2, uint160 argument3, uint256 free0, uint256 free1, uint8 free2, uint256 free3, uint256 free4) internal { address local4 = address(uint160(uint256(argument3))); address local5 = address(uint160(uint256(argument3))); require(free0 < 15530002326905899613, "text 45"); for (uint256 i = 0; i < free2; i++) { namespace0().var1[uint256(argument0) % 5].move(address(uint160(uint256(argument0))), free1); } }
function other_function1_cff4a2de(uint112 argument0, uint64 argument1, bytes1 argument2, uint160 argument3, uint256 free0, uint256 free1, uint8 free2, uint256 free3, uint256 free4) internal { namespace0().var1[uint256(argument1) % 5].move(address(uint160(msg.value)), free4); }
function function4_8e8f3673(uint256 argument0, uint8 free0) public view { unchecked { for (uint256 i = 0; i < free0; i++) { if ((uint256(uint160(IMMUTABLE1)) > 7)) revert Error0_2cb5b69b(address(uint160(argument0)), uint8(argument0), address(uint160(argument0))); } } }
function function9_63750474(uint128 argument0) public pure returns (uint128, uint256) { return inner_function9_63750474(argument0); }
function inner_function9_63750474(uint128 argument0) internal pure returns (uint128, uint256) { bytes4 local1 = bytes4(uint32(uint256(argument0))); return (uint128(uint256(keccak256(abi.encode((uint256(11157693510248342658668129246031391117730046725219593900485338497974418374366) * uint256(0)), uint256(uint32(local1)))))), (uint256(31002836907397483328892522136546676002073379742199407483519596711468422795168) >> uint256(33207638312022959473059773178582462997959507676451921766173668507022656354331))); }
function function5_a6429679(address argument0, uint64 argument1, bytes32 argument2, address argument3) public view {  inner_function5_a6429679(argument0, argument1, argument2, argument3); }
function inner_function5_a6429679(address argument0, uint64 argument1, bytes32 argument2, address argument3) internal view { unchecked { if ((uint256(uint160(IMMUTABLE0)) > 7)) revert Error1_fd91a06e(); } }
}
contract Generated {
struct Record { uint256 count; address owner; bool open; }
struct Note { int24 level; string text; bytes32[] tags; }
enum Phase { Idle, Open, Closed }
using Sets for Sets.Set; using Ledgers for Ledgers.Ledger;
mapping(string => mapping(bytes32 => uint64)) internal var0;
mapping(bytes32 => address) internal var1;
mapping(bool => mapping(bytes32 => uint256)) public var2;
address internal var3;
mapping(address => uint128[]) internal var4;
mapping(bool => mapping(uint8 => address)) public var5;
mapping(address => Record[]) internal var6;
bytes4[3] internal var7;
mapping(bool => mapping(string => uint128)) public var8;
Record[] internal var9;
mapping(string => int256) public var10;
mapping(bytes32 => Record) internal var11;
event Event0_d74d044b();
event Event1_186e2d1f(uint128);
event Event2_9888cdbc();
error Error0_69f988ae();
error Error1_bd05bad2(uint64);
error Error2_52dd2e7b();
error Error3_b2784a86(bytes32, string);
error Error4_5068a464(uint256, uint256, address, uint64);
bytes32 constant CONSTANT0 = bytes32(uint256(16622101634983201761155682172945246245070040833212987248767978362667192867667));
bytes32 constant CONSTANT1 = bytes32(uint256(14));
uint256 immutable IMMUTABLE0 = uint256(6);
bool internal lock;
modifier locked() { require(lock == false, "locked"); lock = true; _; lock = false; }
constructor(uint8 argument0, bytes4 argument1, bool argument2) public { emit Event1_186e2d1f(uint128(uint256(argument2 ? 1 : 0))); }
function function20_147dca8b(uint16 argument0, uint256 argument1, bytes32 argument2, uint256 free0, uint256 free1) public { address local3 = address(uint160(argument1)); if (free0 < 6992693791833081159) revert Error1_bd05bad2(uint64((uint256(14) & uint256(9)))); try ICallee(var3).peek() returns (uint256) { ICallee(address(uint160(uint256(argument2)))).notify0(IMMUTABLE0); } catch { require(free1 > 17942307105410555900, "text 843427055731195714688708580475028490574198605586285686485629849400098810854065918796412035334356560927378308113526421903"); } }
function function18_6bfb5e6b(uint8 argument0, uint256 free0, uint256 free1, uint256 free2, uint256 free3) public view { if (free0 == uint256(argument0) && (free1 > 8689192394676490632 || free2 > 1605570123624559392)) { if ((uint256(uint160(var3)) > 7)) revert Error4_5068a464(uint256(CONSTANT0), (uint256(argument0) + uint256(0)), address(uint160(uint256(argument0))), uint64(block.timestamp)); } else { require(free3 < 11217787535402551298, "text 166"); } }
function function17_6c921432(uint256 argument0, int128 argument1, bool argument2, string memory argument3, uint256[2][] memory free0, uint256 free1) public view {  inner_function17_6c921432(argument0, argument1, argument2, argument3, free0, free1); }
function inner_function17_6c921432(uint256 argument0, int128 argument1, bool argument2, string memory argument3, uint256[2][] memory free0, uint256 free1) internal view { if (free1 != 0) { free1--;  inner_function17_6c921432(argument0, argument1, argument2, argument3, free0, free1); } uint256 local4 = free0.length; if ((block.timestamp > 7)) revert Error3_b2784a86(bytes32((uint256(int256(argument1)) & uint256(31930063816939843149500788800205121899192322752502890782755995813318754100478))), argument3); }
function function13_decaa9a5(uint96 argument0, uint64 argument1, uint256 free0, uint256 free1) public locked {  inner_function13_decaa9a5(argument0, argument1, free0, free1); }
function inner_function13_decaa9a5(uint96 argument0, uint64 argument1, uint256 free0, uint256 free1) internal { address local2 = address(uint160(uint256(argument0))); uint128 local3 = uint128(uint256(uint160(local2))); if (free0 == uint256(argument0)) revert Error0_69f988ae(); if (free1 == uint256(argument1)) revert Error4_5068a464(uint256(uint160(msg.sender)), block.timestamp, address(uint160(uint256(local3))), uint64(uint256(local3))); emit Event2_9888cdbc(); }
function function3_deab7be8(string memory argument0, uint128 argument1, address argument2, uint112 argument3) public view returns (uint32, uint160) { return inner_function3_deab7be8(argument0, argument1, argument2, argument3); }
function inner_function3_deab7be8(string memory argument0, uint128 argument1, address argument2, uint112 argument3) internal view returns (uint32, uint160) { return (uint32(uint256(uint160(argument2))), uint160(uint256(uint160(var3)))); }
function function14_29373ffa(bytes32 argument0, uint64 argument1, int128 argument2, uint256 free0, uint256 free1) public view {  inner_function14_29373ffa(argument0, argument1, argument2, free0, free1); }
function inner_function14_29373ffa(bytes32 argument0, uint64 argument1, int128 argument2, uint256 free0, uint256 free1) internal view { unchecked { if (free0 != (uint256(7672759249813964952410000048212167192633399805960316666771210365583870884255) >> uint256(29875323557665824466438445388504673182373169179608359096363182079941249411605))) revert Error2_52dd2e7b(); if (free1 != uint256(int256(argument2))) revert Error0_69f988ae(); if ((uint256(uint160(var3)) > 7)) revert Error0_69f988ae(); } }
function function15_b03355cc(bool argument0, uint112 argument1, bytes1 argument2, bytes20 argument3, uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4, uint256 free5) public view { require(free0 > 18001838707815791275, "text 75"); require(free1 != uint256(uint160(var3)), "text 1899084537738713396320755743221317694921262326617082930052498420068092111646773052573149996421589893235280711468000269331"); if (free2 > 11215966576623495746 && (free3 == (uint256(uint8(argument2)) + uint256(0)) || free4 < 16192636083689047376)) { if ((block.timestamp > 7)) revert Error1_bd05bad2(uint64(5625962679768733671)); } else { if (free5 == uint256(uint160(argument3))) revert Error1_bd05bad2(uint64(uint256(argument0 ? 1 : 0))); } }
function function8_c24eeb54(bool argument0, uint128 argument1, uint256 free0, uint256 free1) public view returns (bytes4) { return inner_function8_c24eeb54(argument0, argument1, free0, free1); }
function inner_function8_c24eeb54(bool argument0, uint128 argument1, uint256 free0, uint256 free1) internal view returns (bytes4) { if (free1 != 0) { free1--; return inner_function8_c24eeb54(argument0, argument1, free0, free1); } if (free0 == uint256(argument0 ? 1 : 0)) revert Error1_bd05bad2(uint64(uint256(argument1))); return (bytes4(uint32((var9[uint256(argument0 ? 1 : 0)].open ? 7 : var9[uint256(argument0 ? 1 : 0)].count ^ uint256(uint160(var9[uint256(argument0 ? 1 : 0)].owner)))))); }
function function16_d7f0daa7(int128 argument0, uint160 argument1, address argument2, uint8 free0) public view { bytes4 local3 = bytes4(uint32(((uint256(36807952893733569011399389726623646481175089694838185534490399511630722205801) + uint256(0)) - uint256(0)))); address local4 = address(uint160(uint256(argument1))); for (uint256 i = 0; i < free0; i++) { if ((block.timestamp > 7)) revert Error2_52dd2e7b(); } }
function function1_294cb2b1(Note calldata free0) public view returns (uint32, uint64, int24) { return inner_function1_294cb2b1(free0); }
function inner_function1_294cb2b1(Note calldata free0) internal view returns (uint32, uint64, int24) { uint256 local0 = free0.tags.length; return (uint32(uint256(uint160(var1[bytes32(block.timestamp)]))), uint64(IMMUTABLE0), int24(int256(local0))); }
function function11_9122a0b8(uint32 argument0, address argument1, uint32 argument2, uint256[] memory free0, uint256 free1) public locked { function(uint32, address, uint32, uint256[] memory, uint256) internal target = inner_function11_9122a0b8; if (free1 == block.timestamp) target = other_function11_9122a0b8;  target(argument0, argument1, argument2, free0, free1); }
function inner_function11_9122a0b8(uint32 argument0, address argument1, uint32 argument2, uint256[] memory free0, uint256 free1) internal { unchecked { int256 local3 = int256(uint256(argument2)); int24 local4 = int24(int256(uint256(sha256(abi.encode(uint256(argument2), (uint256(56843221261412069587179247406552776964940803530680637127768648101075170775551) + uint256(0))))))); int24 local5 = local4; bytes32 local6 = keccak256(abi.encode(uint256(local3), uint256(argument2))); bytes32 local7 = bytes32(uint256(argument0)); int256 local8 = int256(uint256(local7)); int256 local9 = int256((uint256(local8) ^ uint256(9))); uint8 local10 = uint8(uint256(uint160(var3))); for (uint256 i = 0; i < free0.length; i++) { emit Event0_d74d044b(); } } }
function other_function11_9122a0b8(uint32 argument0, address argument1, uint32 argument2, uint256[] memory free0, uint256 free1) internal { emit Event0_d74d044b(); }
function function5_506f9f08(uint160 argument0, address argument1, bytes20 argument2, uint128 argument3, uint256 free0, uint256 free1, uint256 free2) public locked {  inner_function5_506f9f08(argument0, argument1, argument2, argument3, free0, free1, free2); }
function inner_function5_506f9f08(uint160 argument0, address argument1, bytes20 argument2, uint128 argument3, uint256 free0, uint256 free1, uint256 free2) internal { if (free2 != 0) { free2--;  inner_function5_506f9f08(argument0, argument1, argument2, argument3, free0, free1, free2); } uint256 local4 = uint256(uint160(argument1)); address local5 = var3; require(free0 > 6029865404130402981, "text 1337759353132607162829554331050789092193887967885552315220818693820281364449413219858833892298537006341993307577920592991"); require(free1 != uint256(uint160(var3)), "text 629928161641249747980342553989955258915593624336320325052856385282075323380890229829976285261883216907899917341576247688"); var6[address(uint160(uint256(uint160(argument2))))].push(Record(uint256(uint160(msg.sender)), address(uint160((local4 * uint256(0)))), (uint256(uint160(argument2)) > 7))); }
function function4_613f44c1(int8 argument0) public view returns (uint8, uint128[] memory) { return inner_function4_613f44c1(argument0); }
function inner_function4_613f44c1(int8 argument0) internal view returns (uint8, uint128[] memory) { uint256 local1 = uint256(uint160(var3)); bool local2 = (uint256(CONSTANT0) > 7); return (uint8(uint256(CONSTANT1)), var4[var3]); }
function function7_72caeda0(uint256 argument0, bytes16 argument1, address argument2, uint64 argument3, uint256 free0, uint8 free1) public { bytes32 local4 = bytes32(uint256(uint128(argument1))); require(free0 == (uint256(10) >> uint256(12)), "text 672916068960722720885748982511908722307631482229475712722802168676025933785970350554184326668976639679945070420634277352"); for (uint256 i = 0; i < free1; i++) { var8[(uint256(uint128(argument1)) > 7)]["text 1120304614057010868774805162261679429096266365372172221765124170360596526328346577511316564561906530087089527804527716656"] = uint128(uint256(uint160(var3))); } }
function function0_b82cc6ab(uint8 free0) public { address local0 = address(uint160(((uint256(57590617781137269358175100538138223168087253174943919047278233811155237414129) & uint256(41391939115301099019027784475333544563642168581253759410706257088979874236558)) >> IMMUTABLE0))); bytes4 local1 = bytes4(uint32(uint256(uint160(local0)))); for (uint256 i = 0; i < free0; i++) { var0["text 443639533924481985706913330934993271185383614274392340992002429417780360863679209125959722195710294183448343628522463595"][bytes32(uint256(uint160(msg.sender)))] = uint64((uint256(uint160(local0)) - uint256(0))); } }
function function10_a513bc21(bool argument0, bytes4 argument1, Phase argument2, uint160 argument3) public {  inner_function10_a513bc21(argument0, argument1, argument2, argument3); }
function inner_function10_a513bc21(bool argument0, bytes4 argument1, Phase argument2, uint160 argument3) internal { address local4 = address(uint160(1592658092823518431138799671727241087904204751)); var11[bytes32(block.timestamp)] = Record((uint256(13) | uint256(CONSTANT1)), address(uint160((uint256(argument0 ? 1 : 0) * uint256(0)))), (uint256(uint160(local4)) > 7)); }
function function6_64103209(uint256 free0, uint256 free1, uint256 free2, uint256 free3) public {  inner_function6_64103209(free0, free1, free2, free3); }
function inner_function6_64103209(uint256 free0, uint256 free1, uint256 free2, uint256 free3) internal { bytes32 local0 = bytes32(block.timestamp); int24 local1 = int24(int256(uint256(local0))); if (free0 < 8751244077207708992 && (free1 != uint256(uint160(var3)) || free2 != uint256(local0))) { var7[block.timestamp % 3] = bytes4(uint32(uint256(local0))); } else { require(free3 < 6664252362377581601, "text 611943001426317413634607821714949756586331310213807348481330799387013168381444962948852029499161723390222402580884209450"); } }
function function19_6cad8f5f(uint24 argument0, string calldata argument1, uint24 argument2, bytes[2] calldata free0, uint256 free1) public { address local3 = address(uint160((uint256(uint160(var3)) ^ uint256(argument0)))); uint256 local4 = free0[1].length; if (free1 > 9114541709103538220) revert Error4_5068a464(local4, (uint256(argument0) ^ uint256(16338013297570472791208606873100699244178046826479643495969242996613697452478)), local3, uint64(uint256(CONSTANT0))); new GeneratedChild0(int24(int256((local4 ^ uint256(10)))), uint8(87)); }
function function9_88ed6efb(Phase argument0, uint256 free0, uint256 free1, uint256 free2, uint256 free3) public {  inner_function9_88ed6efb(argument0, free0, free1, free2, free3); }
function inner_function9_88ed6efb(Phase argument0, uint256 free0, uint256 free1, uint256 free2, uint256 free3) internal { unchecked { if (free0 > 9169934172400960091 && (free1 != uint256(argument0) || free2 > 6927228044623219762)) { var10["text 176"] = int256(uint256(argument0)); } else { require(free3 > 15466648556584878821, "text 1076470973804451035799723794045281137889503400155062956800800754857977654038876618840257441405853877203008264645907475742"); } } }
function function12_25c67ca2(uint112 argument0, bytes4 argument1, uint24 argument2, bool argument3, uint8 free0, uint256 free1) public {  inner_function12_25c67ca2(argument0, argument1, argument2, argument3, free0, free1); }
function inner_function12_25c67ca2(uint112 argument0, bytes4 argument1, uint24 argument2, bool argument3, uint8 free0, uint256 free1) internal { if (free1 != 0) { free1--;  inner_function12_25c67ca2(argument0, argument1, argument2, argument3, free0, free1); return; } for (uint256 i = 0; i < free0; i++) { emit Event1_186e2d1f(uint128(uint256(uint160(var3)))); } }
function function2_b350addb(Phase argument0, uint24 argument1, int24 argument2) public payable { uint8 local3 = uint8(uint256(uint160(var3))); bytes4 local4 = bytes4(uint32(uint256(int256(argument2)))); var2[(uint256(argument0) > 7)][bytes32(msg.value)] = uint256(7); }
}