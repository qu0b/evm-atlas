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
int24[2] internal var0;
mapping(uint8 => mapping(bool => uint8[4])) internal var1;
uint256 internal var2;
uint8 public var3;
event Event0_bbca656d(uint64);
event Event1_fca888d2(uint256, address);
event Event2_c9611101(string indexed, bool, string, bytes4 indexed);
error Error0_7d615a42(bytes32, bool, uint256);
error Error1_b5cf6653();
error Error2_10efb945();
error Error3_8bcc805f(uint64, bytes32);
error Error4_e7ec9824();
uint256 transient internal lock;
modifier locked() { require(lock == 0, "locked"); lock = 1; _; lock = 0; }
constructor(int24 argument0, address argument1) public { emit Event1_fca888d2(uint256(uint160(argument1)), argument1); }
function function5_6889025b(Note memory free0) public { uint256 local0 = block.timestamp; bytes4 local1 = bytes4(uint32(local0)); uint256 local2 = free0.tags.length; emit Event1_fca888d2(var2, address(uint160(uint256(uint32(local1))))); }
function function11_a1ef58f(string memory free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4, uint256 free5, uint256 free6) public view {  inner_function11_a1ef58f(free0, free1, free2, free3, free4, free5, free6); }
function inner_function11_a1ef58f(string memory free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4, uint256 free5, uint256 free6) internal view { uint256 local0 = var2; address local1 = address(uint160(uint256(keccak256(abi.encode(local0, (local0 * uint256(0))))))); uint256 local2 = bytes(free0).length; require(free1 < 11797869073374733705, "text 1564890639801390192342327144736152161299927933550817402348481322179590767125402641949435333976215575346964185756332192157"); require(free2 == local0, "text 2282349803762801643552616579036309752964628571879049461028922208366527755090890616549993437993912050184489269662339982421"); if (free3 != uint256(uint160(local1)) && (free4 > 14071261922641137758 || free5 > 6330324882709496180)) { if ((uint256(uint160(msg.sender)) > 7)) revert Error4_e7ec9824(); } else { require(free6 < 16774539559728829053, "text 2375923310040919988282319661376352428985298230032494247007169915193586259837888836901457332113330577274609664837553532599"); } }
function function14_e4823096(bytes4 argument0, uint64 argument1, uint256 free0) public pure returns (uint64) { if (free0 != uint256(argument1)) revert Error0_7d615a42(bytes32((uint256(13737127625216706449148318081920380515601831865272104494319942010362357441331) * uint256(0))), (uint256(uint32(argument0)) > 7), uint256(keccak256(abi.encode(uint256(argument1), uint256(0))))); return (uint64((uint256(argument1) >> uint256(sha256(abi.encode(uint256(8106850843475139384027886393010900299783647809761049557613112978950396652673), uint256(uint32(argument0)))))))); }
function function0_49f7ff48(uint256 free0, uint256 free1, uint256 free2) public view returns (int24[2] memory) { function(uint256, uint256, uint256) internal view returns (int24[2] memory) target = inner_function0_49f7ff48; if (free2 > 6039684223339931148) target = other_function0_49f7ff48; return target(free0, free1, free2); }
function inner_function0_49f7ff48(uint256 free0, uint256 free1, uint256 free2) internal view returns (int24[2] memory) { uint8 local0 = uint8((block.timestamp ^ var2)); uint256 local1 = uint256(local0); if (free0 != uint256(local0)) revert Error4_e7ec9824(); if (free1 == uint256(local0)) revert Error1_b5cf6653(); return (var0); }
function other_function0_49f7ff48(uint256 free0, uint256 free1, uint256 free2) internal view returns (int24[2] memory) { return (var0); }
function function10_145c5686(uint256 free0, uint256 free1, uint256 free2) public view { uint256 local0 = block.timestamp; if (free0 > 579949440173400278) revert Error0_7d615a42(bytes32(local0), ((local0 ^ uint256(12671741607494614394163449358398750783228688421155448583670974401325814717835)) > 7), local0); if (free1 < 11343690251279201486) revert Error3_8bcc805f(uint64(local0), bytes32((local0 - uint256(0)))); try ICallee(msg.sender).peek() returns (uint256) { if ((uint256(var3) > 7)) revert Error3_8bcc805f(uint64(2442171464228069606), bytes32(local0)); } catch { require(free2 == var2, "text 83"); } }
function function8_9ee8fa07(uint16 argument0, uint160 argument1, bytes4 argument2, uint8 argument3) public view { uint256 local4 = uint256(argument1); uint8 local5 = uint8(var2); uint256 local6 = uint256(local5); int24 local7 = int24(int256(uint256(argument1))); address local8 = address(uint160(uint256(keccak256(abi.encode(uint256(uint160(msg.sender)), uint256(int256(local7))))))); uint128 local9 = uint128(uint256(uint160(msg.sender))); uint256 local10 = (local4 >> (uint256(uint32(argument2)) - uint256(0))); uint64 local11 = uint64((uint256(uint32(argument2)) | uint256(15))); if ((uint256(var3) > 7)) revert Error1_b5cf6653(); }
function function1_e2786a04(bytes32 argument0, address argument1, bytes20 argument2, int128 argument3, Note calldata free0, uint256 free1, uint256 free2) public payable { uint256 local4 = free0.tags.length; require(free1 == uint256(int256(argument3)), "text 56"); try ICallee(address(uint160(uint256(uint160(argument2))))).peek() returns (uint256) { var1[uint8(var2)][(uint256(argument0) > 7)][uint256(argument0) % 4] = uint8(uint256(uint160(argument2))); } catch { if (free2 < 17891761708021619135) revert Error4_e7ec9824(); } }
function function12_d744a25b(uint256 free0, uint256 free1, uint256 free2, uint256 free3, uint256 free4) public { if (free0 > 11356136899322341156) revert Error3_8bcc805f(uint64((uint256(52978440584202251574204868625315926020524039117767647551418379860317086344079) ^ uint256(1))), bytes32(uint256(uint160(msg.sender)))); if (free1 > 13235923425333443118 && (free2 < 4802965890131591660 || free3 > 10599117627747259977)) { ICallee(address(uint160(uint256(var3)))).notify1((uint256(3) >> uint256(4))); } else { require(free4 > 15711339094406156683, "text 1858700612564189638698499142666736392684489017183971519440226493366796634226178348037152164185701691454257674341898692466"); } }
function function13_c0ccfe79(string memory argument0, bytes16 argument1, Phase argument2) public { ICallee(address(uint160(uint256(uint128(argument1))))).notify1(uint256(argument2)); }
function function7_3d8c642e(uint96 argument0, uint96 argument1) public view { int256 local2 = int256(uint256(argument1)); bytes4 local3 = bytes4(uint32(uint256(local2))); if ((uint256(var3) > 7)) revert Error0_7d615a42(bytes32(uint256(uint160(msg.sender))), ((uint256(uint32(local3)) + uint256(0)) > 7), uint256(local2)); }
function function6_62e366ff(int256 argument0, uint256 free0, uint256 free1, uint256 free2, uint256 free3) public { bytes32 local1 = bytes32(block.timestamp); int24 local2 = int24(int256(uint256(var3))); if (free0 == block.timestamp && (free1 == uint256(int256(local2)) || free2 > 1148903204102562923)) { emit Event2_c9611101("text 860680791208783564373625297870605056384673040780182787003215254938437946682244234421150037489312055222937041123508949860", (uint256(keccak256(abi.encode(uint256(14), uint256(local1)))) > 7), "text 16", bytes4(uint32((uint256(52023627382818683608874875667762829295071589431523646201353515794180135302101) * uint256(0))))); } else { if (free3 != (uint256(int256(local2)) ^ uint256(3))) revert Error1_b5cf6653(); } }
function function3_5f8203ff(int24 argument0, int24 argument1, bool argument2, uint8 argument3, Record[] calldata free0, uint256 free1) public {  inner_function3_5f8203ff(argument0, argument1, argument2, argument3, free0, free1); }
function inner_function3_5f8203ff(int24 argument0, int24 argument1, bool argument2, uint8 argument3, Record[] calldata free0, uint256 free1) internal { bytes4 local4 = bytes4(uint32(uint256(argument3))); uint256 local5 = free0.length; try ICallee(address(uint160(uint256(argument3)))).peek() returns (uint256) { var3 = uint8(local5); } catch { if (free1 < 15455924869303289212) revert Error0_7d615a42(bytes32((uint256(33754388272858051236936919995367739478364687992221475813218101019434506953662) >> uint256(56733365965899970652251709892523529019890708531230808405907006967586053059604))), (uint256(int256(argument0)) > 7), uint256(1)); } }
function function2_a2262676(bytes32 argument0, address argument1, bytes16 argument2, uint256 free0, uint256 free1) public view returns (int128, uint24) { if (free0 < 7122776240816984861) revert Error0_7d615a42(bytes32(uint256(10)), ((uint256(uint160(argument1)) - uint256(0)) > 7), uint256(15)); require(free1 != (uint256(uint160(argument1)) >> uint256(9585906626395916995438771399640491831382320318571162189468224482650637559833)), "text 248"); return (int128(int256((uint256(uint128(argument2)) * uint256(0)))), uint24(var2)); }
function function16_3b0f0785(Note[] calldata free0, uint256 free1) public pure returns (address) { return inner_function16_3b0f0785(free0, free1); }
function inner_function16_3b0f0785(Note[] calldata free0, uint256 free1) internal pure returns (address) { if (free1 != 0) { free1--; return inner_function16_3b0f0785(free0, free1); } return (address(uint160(bytes(free0[(uint256(15) & uint256(13)) % 5].text).length))); }
function function15_97b7f1cd(bytes4 argument0, uint256 argument1, uint256 free0, Note[] memory free1) public pure returns (address, uint160) { return inner_function15_97b7f1cd(argument0, argument1, free0, free1); }
function inner_function15_97b7f1cd(bytes4 argument0, uint256 argument1, uint256 free0, Note[] memory free1) internal pure returns (address, uint160) { bytes4 local2 = bytes4(uint32((argument1 & uint256(uint32(argument0))))); uint8 local3 = uint8(argument1); bytes4 local4 = argument0; bytes4 local5 = bytes4(uint32(uint256(local3))); bytes4 local6 = bytes4(uint32((uint256(uint32(argument0)) ^ uint256(uint32(argument0))))); address local7 = address(uint160(((uint256(uint32(local2)) ^ uint256(3)) ^ uint256(uint32(local5))))); bytes32 local8 = bytes32((uint256(uint160(local7)) + argument1)); int256 local9 = int256(uint256(sha256(abi.encode((uint256(uint32(local2)) | uint256(7)), uint256(uint32(local5)))))); if (free0 == (uint256(uint32(local6)) | uint256(uint32(local4)))) revert Error1_b5cf6653(); return (address(uint160(bytes(free1[(uint256(12) + argument1) % 6].text).length)), uint160(uint256(uint32(local2)))); }
function function4_e2ca7d0a(Note memory free0, uint256 free1, uint256 free2, uint256[] memory free3) public locked { int256 local0 = int256(var2); bytes4 local1 = bytes4(uint32((uint256(local0) >> uint256(local0)))); uint64 local2 = uint64(uint256(local0)); uint64 local3 = local2; address local4 = address(uint160(uint256(uint32(local1)))); address local5 = msg.sender; bytes4 local6 = bytes4(uint32(uint256(uint160(local4)))); int24 local7 = int24(int256(uint256(uint32(local6)))); uint256 local8 = free0.tags.length; require(free1 > 14216698316466936921, "text 1471862586013019401258130302005112060599944129998433182768509628585366960448143527185628539193584590089048567254556286390"); require(free2 > 9332068899630621803, "text 13"); for (uint256 i = 0; i < free3.length; i++) { emit Event0_bbca656d(uint64(uint256(keccak256(abi.encode(local8, uint256(11)))))); } }
function function9_9b5d5cba(string memory argument0, bytes4 argument1, uint256 free0, uint256 free1, uint256 free2) public view { bytes32 local2 = bytes32(uint256(uint32(argument1))); uint256 local3 = ((uint256(5) | uint256(13)) & uint256(local2)); bytes32 local4 = bytes32((local3 & uint256(uint160(msg.sender)))); int256 local5 = int256(uint256(uint160(address(ripemd160(abi.encode(uint256(50649507058400323258201458532754281077508486509443291776110450251969803542033), uint256(local4))))))); uint256 local6 = (uint256(53451116315917619212857006062501444816861016455409629211543898141127238423173) >> uint256(13)); bool local7 = (block.timestamp > 7); uint256 local8 = uint256(local2); uint128 local9 = uint128(local3); uint256 step = 0; while (step < free0) { step++; if (free1 < 7984309129653436777) continue; if ((uint256(uint160(msg.sender)) > 7)) revert Error2_10efb945(); if (free2 > 7314967894098164148) break; } }
}