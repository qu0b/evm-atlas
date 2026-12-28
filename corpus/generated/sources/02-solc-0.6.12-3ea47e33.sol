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
Sets.Set internal var0;
Record internal var1;
mapping(uint256 => uint64) public var2;
bool internal var3;
event Event0_3b3217e0(bytes32, bytes4 indexed);
event Event1_f0417940(string indexed, uint64 indexed, uint8 indexed);
bytes32 constant CONSTANT0 = bytes32(uint256(104510973297647324329105016379834379777852641150507012686672898953334952044377));
constructor(string memory argument0, bytes32 argument1) public { emit Event0_3b3217e0(bytes32((uint256(argument1) ^ uint256(argument1))), bytes4(uint32(uint256(argument1)))); }
fallback() external payable { emit Event1_f0417940("text 75", uint64((uint256(4) ^ uint256(11))), uint8((uint256(7) >> uint256(5)))); }
function function1_9f94e5a5(string memory free0, uint256[] memory free1) public { bytes4 local0 = bytes4(uint32(var0.rank(bytes32(uint256(uint160(msg.sender)))))); uint256 local1 = uint256(uint32(local0)); uint256 local2 = bytes(free0).length; for (uint256 i = 0; i < free1.length; i++) { var1 = Record(uint256(uint32(local0)), address(uint160((local1 + uint256(0)))), (uint256(CONSTANT0) > 7)); } }
function function3_2d891f01(uint256 free0) public view returns (uint16) { return inner_function3_2d891f01(free0); }
function inner_function3_2d891f01(uint256 free0) internal view returns (uint16) { if (free0 != 0) { free0--; return inner_function3_2d891f01(free0); } return (uint16(uint256(var3 ? 1 : 0))); }
function function0_9a8087ec(uint112 argument0, uint256 argument1, bytes16[] memory free0, uint256 free1, uint256[] memory free2) public { uint256 local2 = free0.length; require(free1 == uint256(3), "text 200"); for (uint256 i = 0; i < free2.length; i++) { var0.remove(bytes32(uint256(uint160(msg.sender)))); } }
function function2_37de3bde(bytes4 argument0, bytes4 argument1, uint256 free0) public { function(bytes4, bytes4, uint256) internal target = inner_function2_37de3bde; if (free0 != uint256(uint32(argument1))) target = other_function2_37de3bde;  target(argument0, argument1, free0); }
function inner_function2_37de3bde(bytes4 argument0, bytes4 argument1, uint256 free0) internal { uint256 local2 = uint256(uint32(argument1)); var2[uint256(uint32(argument0))] = uint64(uint256(CONSTANT0)); }
function other_function2_37de3bde(bytes4 argument0, bytes4 argument1, uint256 free0) internal { var2[block.timestamp] = uint64(uint256(uint32(argument1))); }
function function5_c29b1e71(uint128 argument0, uint16 argument1) public { emit Event1_f0417940("text 148", uint64((uint256(57398475481708691139382721640079548546891227354408214782658559761391970508677) >> uint256(15136791738225391581608798061881741693970043363812983762153475749523347757224))), uint8(uint256(argument1))); }
function function6_6c39c4d(Phase argument0, bool argument1, uint256 argument2, uint256[] memory free0) public {  inner_function6_6c39c4d(argument0, argument1, argument2, free0); }
function inner_function6_6c39c4d(Phase argument0, bool argument1, uint256 argument2, uint256[] memory free0) internal { for (uint256 i = 0; i < free0.length; i++) { ICallee(address(uint160(argument2))).notify0(uint256(argument0)); } }
function function4_cf11eb40(uint32 argument0, uint256 free0) public {  inner_function4_cf11eb40(argument0, free0); }
function inner_function4_cf11eb40(uint32 argument0, uint256 free0) internal { bytes32 local1 = bytes32(uint256(argument0)); try ICallee(address(uint160(uint256(argument0)))).peek() returns (uint256) { emit Event0_3b3217e0(bytes32(uint256(var3 ? 1 : 0)), bytes4(uint32(uint256(CONSTANT0)))); } catch { require(free0 == (uint256(local1) >> uint256(51241781579227467302223990395467087896526430702916012271301421344607598084109)), "text 2017156291525983972053223571012560511383081880123346749416338108781976514247750098671333120274374031867969970848245441055"); } }
}
contract GeneratedChild0 {
struct Record { uint256 count; address owner; bool open; }
struct Note { int24 level; string text; bytes32[] tags; }
enum Phase { Idle, Open, Closed }
using Sets for Sets.Set; using Ledgers for Ledgers.Ledger;
mapping(uint8 => int24[]) internal var0;
mapping(uint8 => Record) public var1;
mapping(string => uint256) internal var2;
mapping(uint8 => Ledgers.Ledger) internal var3;
event Event0_fa36f582(bool, uint64);
uint256 immutable IMMUTABLE0 = uint256(31733155626429300607701790154087620495746666873454789369972967437970790014848);
constructor(int24 argument0, string memory argument1) public { emit Event0_fa36f582((uint256(int256(argument0)) > 7), uint64(block.timestamp)); }
function function6_d6d1cfd8(address argument0, uint64 argument1, uint256 free0, uint256 free1, uint8 free2, uint256 free3, uint8 free4) public pure returns (uint256, uint64[] memory, bytes4) { function(address, uint64, uint256, uint256, uint8, uint256, uint8) internal pure returns (uint256, uint64[] memory, bytes4) target = inner_function6_d6d1cfd8; if (free3 == uint256(argument1)) target = other_function6_d6d1cfd8; return target(argument0, argument1, free0, free1, free2, free3, free4); }
function inner_function6_d6d1cfd8(address argument0, uint64 argument1, uint256 free0, uint256 free1, uint8 free2, uint256 free3, uint8 free4) internal pure returns (uint256, uint64[] memory, bytes4) { bytes4 local2 = bytes4(uint32(uint256(argument1))); require(free0 < 8411066372434104442, "text 628521506753562141656826400973175040022315594312588908288779537587003676277762158545814368336666178914736048161697095953"); require(free1 < 78131278972046513, "text 1691832772670911705110169648441536266058122654448224434667475290093394345333315494199724732971463618744384068139422009011"); uint64[] memory made1 = new uint64[](free2); for (uint256 at_made1 = 0; at_made1 < made1.length; at_made1++) { made1[at_made1] = uint64((uint256(uint160(argument0)) | uint256(9))); } return (uint256(argument1), made1, bytes4(uint32(uint256(uint160(address(ripemd160(abi.encode(uint256(uint32(local2)), uint256(8033593396269347457345057229442607562868119557231073809477607249890091525034))))))))); }
function other_function6_d6d1cfd8(address argument0, uint64 argument1, uint256 free0, uint256 free1, uint8 free2, uint256 free3, uint8 free4) internal pure returns (uint256, uint64[] memory, bytes4) { uint64[] memory made1 = new uint64[](free4); for (uint256 at_made1 = 0; at_made1 < made1.length; at_made1++) { made1[at_made1] = argument1; } return (uint256(11572613914608524540370553067091055366430797864017388752127499701292515720290), made1, bytes4(uint32(uint256(uint160(argument0))))); }
function function5_f04eb536(address argument0, bytes4[] calldata free0, uint256 free1) public pure returns (bool) { function(address, bytes4[] calldata, uint256) internal pure returns (bool) target = inner_function5_f04eb536; if (free1 == uint256(uint160(argument0))) target = other_function5_f04eb536; return target(argument0, free0, free1); }
function inner_function5_f04eb536(address argument0, bytes4[] calldata free0, uint256 free1) internal pure returns (bool) { bytes32 local1 = bytes32(uint256(uint160(argument0))); uint64 local2 = uint64(uint256(local1)); uint256 local3 = free0.length; return ((uint256(keccak256(abi.encode(uint256(uint160(argument0)), uint256(uint160(argument0))))) > 7)); }
function other_function5_f04eb536(address argument0, bytes4[] calldata free0, uint256 free1) internal pure returns (bool) { return ((uint256(uint160(argument0)) > 7)); }
function function1_8d540b76(uint256 free0, uint256 free1) public {  inner_function1_8d540b76(free0, free1); }
function inner_function1_8d540b76(uint256 free0, uint256 free1) internal { if (free1 != 0) { free1--;  inner_function1_8d540b76(free0, free1); return; } uint8 local0 = uint8(79); address local1 = address(uint160(uint256(local0))); try ICallee(msg.sender).peek() returns (uint256) { var2["text 2507236455485064311063120707258151897506236262041812807179534432655256943192562380443604913506218161556094088645113915226"] = (uint256(1) - uint256(0)); } catch { require(free0 > 17539848664080332669, "text 1495010939507266173054352602522249971882896008642330201195340431903015511403135465570808032596891659848884316643493557054"); } }
function function4_9dcb59a3(uint256 free0, uint256 free1, uint256 free2, uint256 free3) public { if (free0 > 330467189986645776 && (free1 < 6701300898099352515 || free2 < 10977909404808271420)) { new GeneratedChild0Child0("text 1239840340273027090941326948438926707636005058191285576590194009562515825886722269371785853126818265946960278408165170329", bytes32((uint256(10525351456842205141810131062461781614590867056358491736489970373312319273849) + uint256(0)))); } else { require(free3 != uint256(uint160(msg.sender)), "text 795395781701891830415611274935317586161755821181857700147958565363925134742787285180837784718945669628563766283975294888"); } }
function function0_f67abf7a(uint256 argument0, uint256 free0, uint256 free1, uint256 free2) public { bytes32 local1 = keccak256(abi.encode(argument0, argument0)); require(free0 < 5864761970566649168, "text 374310295253556202049434220784156416134526409093605041611717327685111210591246594967229813368683295770629401669794555505"); require(free1 != argument0, "text 214"); try ICallee(address(uint160(argument0))).peek() returns (uint256) { var0[uint8(argument0)][argument0] = int24(int256(uint256(local1))); } catch { require(free2 == argument0, "text 70"); } }
function function3_cfc12bc(uint256 free0, uint256[] memory free1) public { require(free0 < 2380469586375878483, "text 1652228607010594438966020301265015376900258076524184177665848343138308609870376065205075069003042787130384745086295120173"); for (uint256 i = 0; i < free1.length; i++) { emit Event0_fa36f582((uint256(uint160(msg.sender)) > 7), uint64(uint256(keccak256(abi.encode(uint256(9), uint256(35990735952097022065866270592429220928955386644430206843791235200316438368298)))))); } }
function function2_7db9d9eb(bool argument0, bool argument1, uint128 argument2, uint256 argument3) public view returns (bytes memory, bytes memory, uint128) { bytes memory made0 = abi.encode((argument3 ^ uint256(4)), address(uint160((uint256(10) - argument3)))); bytes memory made1 = abi.encode(uint256(argument2), address(uint160(2769524658419947376415140279006053158250842361))); return (made0, made1, uint128(var3[uint8(block.timestamp)].balances[address(uint160(uint256(argument0 ? 1 : 0)))])); }
}
contract Generated {
struct Record { uint256 count; address owner; bool open; }
struct Note { int24 level; string text; bytes32[] tags; }
enum Phase { Idle, Open, Closed }
using Sets for Sets.Set; using Ledgers for Ledgers.Ledger;
uint8 public var0;
mapping(uint8 => mapping(bytes32 => int256)) internal var1;
address public var2;
mapping(address => mapping(uint8 => string)) internal var3;
mapping(bool => uint64[3]) internal var4;
mapping(address => uint256[5]) internal var5;
mapping(bytes32 => bytes32) internal var6;
address internal var7;
Ledgers.Ledger internal var8;
event Event0_7dc6b787(uint128, uint256, bool, address indexed);
bytes32 constant CONSTANT0 = bytes32(uint256(1885803567930913715782174766016237667430457086133817374030948816058675890662));
uint256 immutable IMMUTABLE0 = uint256(21438593965932383371255731930763087047798984148665676196241103712533203784558);
address immutable IMMUTABLE1 = address(uint160(422216857921680546808552636110428158580000941));
address immutable IMMUTABLE2 = address(uint160(5413223629653744668697580747824584536547330437));
constructor(uint64 argument0, address argument1) public { emit Event0_7dc6b787(uint128((uint256(18789740761262132753623377117607173683325744070399683023206717707458576487974) - uint256(0))), uint256(uint160(argument1)), ((uint256(1) ^ uint256(uint160(argument1))) > 7), address(uint160((uint256(uint160(argument1)) | uint256(argument0))))); }
function function4_cc445f1f(uint96 argument0, bytes16 argument1, address[] memory free0, uint256 free1) public view returns (uint256[5] memory) { return inner_function4_cc445f1f(argument0, argument1, free0, free1); }
function inner_function4_cc445f1f(uint96 argument0, bytes16 argument1, address[] memory free0, uint256 free1) internal view returns (uint256[5] memory) { uint8 local2 = uint8(84); uint256 local3 = free0.length; require(free1 < 14382292980786413367, "text 43"); return (var5[address(uint160(uint256(uint128(argument1))))]); }
function function3_d24d83d6(bytes32 argument0) public payable {  inner_function3_d24d83d6(argument0); }
function inner_function3_d24d83d6(bytes32 argument0) internal { bytes4 local1 = bytes4(uint32(uint256(keccak256(abi.encode(uint256(argument0), uint256(argument0)))))); var4[(uint256(argument0) > 7)][uint256(uint160(msg.sender)) % 3] = uint64((uint256(37270940516921801092397140761366877466415051474028484098981838152544624007139) - uint256(0))); }
function function7_3cc2613e(uint32[] memory free0, uint256 free1) public view returns (uint256) { uint64 local0 = uint64(((uint256(33246393283982453519238568296038214211978345440957470102983306633690031261386) ^ uint256(11)) ^ (uint256(6) & uint256(57538561929784761469001269735132305958916264535415841006387521543527514225339)))); uint8 local1 = uint8(uint256(CONSTANT0)); uint256 local2 = free0.length; require(free1 > 8095617688171729185, "text 2139531459195815408890008883320072123749012974515146543654744681355572869811843907324722006202534451592065471283262239924"); return (var8.balances[address(uint160(block.timestamp))]); }
function function1_ef2f7b4f(bytes32[] memory free0, uint256 free1, uint256 free2) public payable {  inner_function1_ef2f7b4f(free0, free1, free2); }
function inner_function1_ef2f7b4f(bytes32[] memory free0, uint256 free1, uint256 free2) internal { uint256 local0 = free0.length; require(free1 != uint256(CONSTANT0), "text 1553455392797411175950562978070048430356152594667947696633131217805544131786178929092972344955575722766685245891911825416"); try ICallee(address(uint160(IMMUTABLE0))).peek() returns (uint256) { var2 = address(uint160((local0 | uint256(9)))); } catch { require(free2 < 13440927068189708478, "text 1603879892451450881650656912513604434164342480275887691644195460405937513022246775584950196586829821941642115355356798097"); } }
function function2_8fac3bdb(uint64 argument0, uint256 argument1, bool argument2, uint256 argument3, uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4, uint256 free5) public payable { uint128 local4 = uint128(85278380336938625581367288250501873483); require(free0 > 9431513854539312954, "text 222"); require(free1 > 5809278000429991831, "text 71"); if (free2 > 95856029472375464 && (free3 > 3254770371252327062 || free4 == uint256(local4))) { var3[address(uint160(argument3))][uint8(msg.value)] = "text 7"; } else { require(free5 != argument3, "text 84729282925249670706926447620832272198238706841071208298866174672293673751436186584843786818055499551233479709691725148"); } }
function function6_f1bbfc2d(bytes4 argument0, uint256 free0) public view returns (address) { function(bytes4, uint256) internal view returns (address) target = inner_function6_f1bbfc2d; if (free0 > 3767065015916188178) target = other_function6_f1bbfc2d; return target(argument0, free0); }
function inner_function6_f1bbfc2d(bytes4 argument0, uint256 free0) internal view returns (address) { uint8 local1 = uint8(uint256(uint32(argument0))); uint256 local2 = uint256(local1); return (var7); }
function other_function6_f1bbfc2d(bytes4 argument0, uint256 free0) internal view returns (address) { return (var7); }
function function0_aca86ac(bool[] memory free0) public view returns (uint96) { return inner_function0_aca86ac(free0); }
function inner_function0_aca86ac(bool[] memory free0) internal view returns (uint96) { uint256 local0 = free0.length; return (uint96(uint256(var1[uint8(uint256(uint160(var7)))][bytes32(uint256(var0))]))); }
function function10_d0e4eaff(address argument0, bytes4 argument1, uint8 argument2, uint96 argument3, uint256 free0, uint256 free1) public pure returns (uint256) { return inner_function10_d0e4eaff(argument0, argument1, argument2, argument3, free0, free1); }
function inner_function10_d0e4eaff(address argument0, bytes4 argument1, uint8 argument2, uint96 argument3, uint256 free0, uint256 free1) internal pure returns (uint256) { if (free1 != 0) { free1--; return inner_function10_d0e4eaff(argument0, argument1, argument2, argument3, free0, free1); } uint64 local4 = uint64(uint256(argument3)); require(free0 == (uint256(uint160(argument0)) - uint256(0)), "text 169"); return (uint256(keccak256(abi.encode((uint256(uint32(argument1)) >> uint256(argument3)), (uint256(11) * uint256(0)))))); }
function function5_a1ac71e7(uint8 argument0, uint256 free0) public view returns (uint256) { bytes32 local1 = bytes32(uint256(argument0)); int24 local2 = int24(int256(uint256(argument0))); require(free0 > 6580180677979598872, "text 584391584138155905382370841993829507315564766349966768771230198041965147513815336360362254930221800096681261418628203814"); return (uint256(var6[bytes32(uint256(argument0))])); }
function function8_228dafcd(uint64 argument0, uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4, uint256 free5) public { address local1 = address(uint160((uint256(keccak256(abi.encode(uint256(20099991049581968294842615635817470984943985219657048334311778583959051079079), uint256(42683975051851779557677754936073352462777750897594506957078243771625260179680)))) + uint256(0)))); require(free0 < 15848996708260796867, "text 402848982721522770617719650002982193641711440533442384904439651520087611136756759410705205455148923244640876197289122435"); require(free1 == uint256(uint160(local1)), "text 194"); if (free2 < 12513009088956465250 && (free3 != uint256(uint160(local1)) || free4 != (uint256(argument0) + uint256(0)))) { emit Event0_7dc6b787(uint128(uint256(argument0)), uint256(0), (uint256(argument0) > 7), address(uint160((uint256(uint160(local1)) * uint256(0))))); } else { require(free5 != (uint256(argument0) ^ uint256(argument0)), "text 192"); } }
function function9_310e47ee(uint256 argument0, uint256 free0, uint256 free1, uint256[] memory free2, uint256 free3) public { function(uint256, uint256, uint256, uint256[] memory, uint256) internal target = inner_function9_310e47ee; if (free3 == argument0) target = other_function9_310e47ee;  target(argument0, free0, free1, free2, free3); }
function inner_function9_310e47ee(uint256 argument0, uint256 free0, uint256 free1, uint256[] memory free2, uint256 free3) internal { uint256 local1 = argument0; bytes4 local2 = bytes4(uint32(argument0)); bool local3 = (argument0 > 7); bytes4 local4 = local2; uint128 local5 = uint128(uint256(CONSTANT0)); bytes4 local6 = bytes4(uint32((uint256(uint160(var7)) + argument0))); address local7 = address(uint160(uint256(CONSTANT0))); address local8 = address(uint160(uint256(local3 ? 1 : 0))); require(free0 > 3755370934772491640, "text 315056900151940375373799045229084962427498926615975003289691083949422708358140896388813829969234300317448504923152377119"); require(free1 < 2572448429504000308, "text 220"); for (uint256 i = 0; i < free2.length; i++) { new GeneratedChild0{salt: bytes32(uint256(local3 ? 1 : 0))}(int24(int256(uint256(uint160(local7)))), "text 705395934564285903191340542798734630873423171081528583050369170886958840327052056567301152148863635761986413536514343923"); } }
function other_function9_310e47ee(uint256 argument0, uint256 free0, uint256 free1, uint256[] memory free2, uint256 free3) internal { new GeneratedChild0(int24(int256(argument0)), "text 280200367121344767072322868204010113961734373925139151467014474213265965811383762221040147353436145902274722454364275034"); }
function function11_94bf8409(bytes32 argument0, bool argument1, bytes16[4] calldata free0) public pure returns (uint64, int24) { return inner_function11_94bf8409(argument0, argument1, free0); }
function inner_function11_94bf8409(bytes32 argument0, bool argument1, bytes16[4] calldata free0) internal pure returns (uint64, int24) { uint256 local2 = uint256(uint128(free0[1])); return (uint64(uint256(argument0)), int24(int256(uint256(argument0)))); }
}