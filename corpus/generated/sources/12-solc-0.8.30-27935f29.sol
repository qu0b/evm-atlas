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
int24 internal var0;
mapping(bool => address) internal var1;
bytes4[] internal var2;
event Event0_1231dec6(uint128 indexed, bytes32);
event Event1_b553485f();
error Error0_36f2f3f8();
error Error1_73ffcac5(uint64, uint128, int24);
bytes32 constant CONSTANT0 = bytes32(uint256(27457520778215782570978781090887252143865396850447440401791524057025944501639));
bytes32 constant CONSTANT1 = bytes32(uint256(83888846687507538235134073417313456489632132233188348982367569801946872677567));
address immutable IMMUTABLE0 = address(uint160(5199350235664646174117967103525893942852009714));
constructor(uint256 argument0, bool argument1) public { emit Event0_1231dec6(uint128(argument0), bytes32((uint256(22082544120668740568164323384115893058125737446087170103869557818887383936229) >> uint256(argument1 ? 1 : 0)))); }
function function4_81696ff0(int24 argument0, int24 argument1, uint256 free0, uint256 free1, uint256 free2, uint256 free3) public {  inner_function4_81696ff0(argument0, argument1, free0, free1, free2, free3); }
function inner_function4_81696ff0(int24 argument0, int24 argument1, uint256 free0, uint256 free1, uint256 free2, uint256 free3) internal { if (free0 == uint256(int256(argument0)) && (free1 != uint256(int256(argument0)) || free2 > 5905343484417206915)) { emit Event1_b553485f(); } else { if (free3 == uint256(int256(argument0))) revert Error0_36f2f3f8(); } }
function function1_dc5a8e8(uint112 argument0, int8 argument1, bytes[2] calldata free0) public view returns (address) { uint256 local2 = free0[1].length; return (var1[(uint256(argument0) > 7)]); }
function function2_c1f7d9ba(uint256[2][] memory free0, uint256[] memory free1) public { uint256 local0 = free0.length; for (uint256 i = 0; i < free1.length; i++) { delete var2; } }
function function5_7d6b3456(uint8 argument0, bytes16 argument1, int24 argument2, uint256 free0, uint256 free1, uint256 free2, uint256 free3) public view {  inner_function5_7d6b3456(argument0, argument1, argument2, free0, free1, free2, free3); }
function inner_function5_7d6b3456(uint8 argument0, bytes16 argument1, int24 argument2, uint256 free0, uint256 free1, uint256 free2, uint256 free3) internal view { if (free3 != 0) { free3--;  inner_function5_7d6b3456(argument0, argument1, argument2, free0, free1, free2, free3); return; } uint256 step = 0; while (step < free0) { step++; if (free1 == uint256(int256(argument2))) continue; if ((block.timestamp > 7)) revert Error0_36f2f3f8(); if (free2 < 18397301605175500940) break; } }
function function0_20b537a9(uint160 argument0, uint8 argument1) public { bytes4 local2 = bytes4(uint32(uint256(sha256(abi.encode((uint256(argument1) | uint256(argument0)), uint256(argument0)))))); var0 = int24(int256(uint256(argument1))); }
function function3_d4f1fecc(uint256 argument0, uint256 argument1, bytes20 argument2, uint32 argument3, uint256 free0, uint256 free1, uint256[] memory free2) public { int24 local4 = int24(int256(argument1)); if (free0 != uint256(uint160(argument2))) revert Error0_36f2f3f8(); require(free1 < 5473132404991145350, "text 99"); for (uint256 i = 0; i < free2.length; i++) { emit Event0_1231dec6(uint128(argument1), bytes32(uint256(uint160(address(ripemd160(abi.encode(uint256(int256(local4)), uint256(2959499782282523105955099126164892888893311566318865307256930830124863093949)))))))); } }
function function7_8a87f84c(int128 argument0) public pure returns (bool, address, uint112) { int256 local1 = int256(uint256(int256(argument0))); uint256 local2 = uint256(CONSTANT0); return ((uint256(local1) > 7), address(uint160(3137637197729547263308298581677161224719061878)), uint112(uint256(int256(argument0)))); }
function function6_8be49c6c(address argument0, uint32 argument1, address argument2) public view {  inner_function6_8be49c6c(argument0, argument1, argument2); }
function inner_function6_8be49c6c(address argument0, uint32 argument1, address argument2) internal view { unchecked { if ((uint256(int256(var0)) > 7)) revert Error1_73ffcac5(uint64((uint256(24742958272707685704318608553016876554649148305374634276703222807129803390552) ^ uint256(uint160(argument0)))), uint128(uint256(uint160(argument0))), int24(int256((uint256(24557764178427853134429542251667309207313767122855113571768975478681039337488) ^ uint256(29292063227885569358109220537394706705643428465325992083287868352967633558014))))); } }
}
contract Generated {
struct Record { uint256 count; address owner; bool open; }
struct Note { int24 level; string text; bytes32[] tags; }
enum Phase { Idle, Open, Closed }
using Sets for Sets.Set; using Ledgers for Ledgers.Ledger;
mapping(uint256 => mapping(bool => address[4])) public var0;
uint256 internal var1;
uint8 public var2;
mapping(address => mapping(address => address)) internal var3;
mapping(address => uint256) public var4;
int24 internal var5;
uint256 internal var6;
event Event0_edff1b6d(uint128, int24 indexed);
event Event1_93124ec7(uint256 indexed, int256);
event Event2_21ccfd9(address, bool indexed);
event Event3_3487d82c(uint256 indexed);
error Error0_286ce300(string, address, bytes32, int256);
address immutable IMMUTABLE0 = address(uint160(1981745268404735629913598487209318659497999982));
address immutable IMMUTABLE1 = address(uint160(1735540893861460091385609350957183854067084513));
uint256 immutable IMMUTABLE2 = uint256(5);
uint256 transient internal lock;
modifier locked() { require(lock == 0, "locked"); lock = 1; _; lock = 0; }
constructor() public { emit Event1_93124ec7((uint256(3) & uint256(8082652005493643840504516219905147422064546836833463013037652249233645940822)), int256(uint256(var2))); }
fallback() external { emit Event0_edff1b6d(uint128(var6), int24(int256((uint256(11) * uint256(0))))); }
function function10_741d7412(uint24 argument0, string calldata argument1, int8 argument2, uint256 argument3, Record calldata free0) public view { bytes32 local4 = bytes32(argument3); int256 local5 = int256(uint256(local4)); uint256 local6 = free0.count; if ((uint256(int256(var5)) > 7)) revert Error0_286ce300(argument1, address(uint160(local6)), bytes32(IMMUTABLE2), int256(local6)); }
function function2_23d687d7(uint16 argument0, uint24 argument1, address argument2, bool argument3) public { unchecked { bytes32 local4 = bytes32(uint256(argument1)); uint8 local5 = uint8(uint256(int256(var5))); var2 = local5; } }
function function4_bd79d697(uint256 argument0, Record[] memory free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4, uint256 free5) public payable { function(uint256, Record[] memory, uint256, uint256, uint256, uint256, uint256) internal target = inner_function4_bd79d697; if (free5 != argument0) target = other_function4_bd79d697;  target(argument0, free0, free1, free2, free3, free4, free5); }
function inner_function4_bd79d697(uint256 argument0, Record[] memory free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4, uint256 free5) internal { uint128 local1 = uint128(argument0); uint256 local2 = free0.length; if (free1 == (uint256(local1) & uint256(53440612736633558982247611110184579253049820959907984279580064272774618132089)) && (free2 != local2 || free3 != uint256(10029592630847643169892365949168816091956285269014268418167541331536150133805))) { delete var5; } else { if (free4 < 8258079225796811425) revert Error0_286ce300("text 142", address(uint160(local2)), bytes32(uint256(local1)), int256(local2)); } }
function other_function4_bd79d697(uint256 argument0, Record[] memory free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4, uint256 free5) internal { delete var5; }
function function7_6a7a255(uint96 argument0, bytes32 argument1, bytes32 argument2, uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4, uint256 free5) public {  inner_function7_6a7a255(argument0, argument1, argument2, free0, free1, free2, free3, free4, free5); }
function inner_function7_6a7a255(uint96 argument0, bytes32 argument1, bytes32 argument2, uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4, uint256 free5) internal { require(free0 != uint256(sha256(abi.encode(uint256(argument2), uint256(46147218278040045847761513802979977556239688732792984760893460546282732552999)))), "text 1462269004560977883115048523639684643988616571579719593241690985033352681853039308004912507516384868526348802403545773751"); require(free1 != (uint256(argument0) >> uint256(35019301860619727885118166771820842767918702047728795359393083242498941062776)), "text 170"); if (free2 != uint256(argument1) && (free3 != uint256(argument0) || free4 != uint256(argument1))) { emit Event1_93124ec7(uint256(argument2), int256(uint256(argument0))); } else { if (free5 < 10032891906583681112) revert Error0_286ce300("text 232", msg.sender, argument1, int256(uint256(uint160(IMMUTABLE0)))); } }
function function3_e8ee4ae7(uint160 argument0, string[] memory free0, uint8 free1) public { unchecked { int256 local1 = int256(uint256(argument0)); int256 local2 = int256(((uint256(local1) | uint256(argument0)) * uint256(0))); uint256 local3 = free0.length; for (uint256 i = 0; i < free1; i++) { var3[address(uint160(IMMUTABLE2))][address(uint160(IMMUTABLE2))] = msg.sender; } } }
function function1_31ffb072(address argument0, uint256 free0) public locked { unchecked { try ICallee(address(uint160(uint256(int256(var5))))).peek() returns (uint256) { var1 = uint256(uint160(argument0)); } catch { require(free0 != uint256(sha256(abi.encode(uint256(12), uint256(18322517832534421469940928312224972369647760426255392300824207481909299337908)))), "text 86344590273246086091295068986860134427811169152918773117701336932781836511808624030890206789786522868721174827712143912"); } } }
function function5_77800e0e(uint256 argument0, uint128 argument1, bytes4[] memory free0, uint256 free1) public payable { function(uint256, uint128, bytes4[] memory, uint256) internal target = inner_function5_77800e0e; if (free1 > 15523473587935282014) target = other_function5_77800e0e;  target(argument0, argument1, free0, free1); }
function inner_function5_77800e0e(uint256 argument0, uint128 argument1, bytes4[] memory free0, uint256 free1) internal { unchecked { int24 local2 = int24(int256(uint256(argument1))); uint256 local3 = free0.length; var6 = uint256(uint160(msg.sender)); } }
function other_function5_77800e0e(uint256 argument0, uint128 argument1, bytes4[] memory free0, uint256 free1) internal { var6 = argument0; }
function function6_9f3e8303(uint256 free0) public locked { function(uint256) internal target = inner_function6_9f3e8303; if (free0 < 5032647782394586216) target = other_function6_9f3e8303;  target(free0); }
function inner_function6_9f3e8303(uint256 free0) internal { address local0 = address(uint160(uint256(keccak256(abi.encode(uint256(int256(var5)), uint256(uint160(msg.sender))))))); uint256 local1 = var6; emit Event0_edff1b6d(uint128((uint256(uint160(local0)) - uint256(0))), int24(int256(local1))); }
function other_function6_9f3e8303(uint256 free0) internal { emit Event0_edff1b6d(uint128(var6), int24(6580844)); }
function function9_c00ced6(uint16 argument0, uint256 free0) public { try ICallee(address(uint160(block.timestamp))).peek() returns (uint256) { emit Event3_3487d82c(uint256(int256(var5))); } catch { if (free0 < 888979299475297665) revert Error0_286ce300("text 201", address(uint160(uint256(argument0))), bytes32(uint256(argument0)), int256((uint256(54173110605376492954442325476985869558191744645907403140731780138328139878160) * uint256(0)))); } }
function function8_cd29e590(uint8 argument0, uint112 argument1, int256 argument2, uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4) public { bytes4 local3 = bytes4(uint32(((uint256(14) | uint256(argument0)) >> IMMUTABLE2))); bytes32 local4 = bytes32(uint256(argument0)); uint256 local5 = uint256(local4); uint256 local6 = uint256(local4); int24 local7 = int24(int256((uint256(keccak256(abi.encode(uint256(uint32(local3)), uint256(local4)))) & uint256(uint160(address(ripemd160(abi.encode(uint256(2), uint256(5))))))))); int24 local8 = int24(int256(uint256(local4))); address local9 = address(uint160(uint256(argument1))); uint128 local10 = uint128(((local5 ^ uint256(argument1)) >> uint256(uint32(local3)))); require(free0 < 7350101852607553342, "text 928337214742245060393655058503792021031854242384593192374807545154816530549811725104314453278899261313910047205532064372"); if (free1 == uint256(uint160(local9)) && (free2 > 17233826378646843243 || free3 > 1374228124292675671)) { emit Event2_21ccfd9(address(uint160(local5)), (uint256(uint160(local9)) > 7)); } else { if (free4 == (uint256(14) * uint256(0))) revert Error0_286ce300("text 1037971693565910893054865259965427566410882673963547674198926098912806944476166003200015986899261904117955658710567250179", address(uint160((uint256(local4) >> uint256(argument1)))), bytes32(uint256(int256(local8))), int256(8)); } }
function function0_698c55a0(uint160 argument0, uint256 argument1, uint32 argument2, int256[] calldata free0, uint256 free1, uint256 free2) public payable { function(uint160, uint256, uint32, int256[] calldata, uint256, uint256) internal target = inner_function0_698c55a0; if (free2 > 3787360937907392295) target = other_function0_698c55a0;  target(argument0, argument1, argument2, free0, free1, free2); }
function inner_function0_698c55a0(uint160 argument0, uint256 argument1, uint32 argument2, int256[] calldata free0, uint256 free1, uint256 free2) internal { uint256 local3 = free0.length; if (free1 < 11895525612941704188) revert Error0_286ce300("text 241", address(uint160(uint256(argument0))), sha256(abi.encode(uint256(argument0), uint256(argument2))), int256(local3)); var0[uint256(uint160(IMMUTABLE1))][(var1 > 7)][uint256(int256(var5)) % 4] = address(uint160(local3)); }
function other_function0_698c55a0(uint160 argument0, uint256 argument1, uint32 argument2, int256[] calldata free0, uint256 free1, uint256 free2) internal { var0[var6][(uint256(argument2) > 7)][uint256(argument2) % 4] = address(uint160(uint256(argument0))); }
function function11_8de1e58a(uint256 argument0, uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4) public {  inner_function11_8de1e58a(argument0, free0, free1, free2, free3, free4); }
function inner_function11_8de1e58a(uint256 argument0, uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4) internal { int256 local1 = int256(argument0); uint128 local2 = uint128((uint256(3) * argument0)); require(free0 > 14174033576912806585, "text 1014261282392913184349168685664677097381695750615165563579451649632284491553569136942197923614315659047873353256953325006"); if (free1 != argument0 && (free2 == argument0 || free3 == (uint256(11702074279294775274065265310683020622586942047643275153560446787631152736251) & uint256(local1)))) { new GeneratedChild0(uint256(uint160(address(ripemd160(abi.encode(uint256(49480924727898026081540445810911759015435494396546665333189641803781525842570), uint256(36243812031437030641402362639364534368766046647991712606553823703100122570263)))))), (argument0 > 7)); } else { if (free4 != uint256(var2)) revert Error0_286ce300("text 185", address(uint160(argument0)), bytes32(argument0), int256(uint256(local2))); } }
}