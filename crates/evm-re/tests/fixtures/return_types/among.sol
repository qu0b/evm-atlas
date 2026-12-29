pragma experimental ABIEncoderV2;
// Results that could be taken for a text or a list next to values, or whose text is somewhere else.
contract Among {
    struct One { string text; }
    struct Pair { uint256 id; string text; }
    struct Front { string text; uint256 id; address owner; }
    struct Listed { uint256 id; uint256[] ids; }
    struct Deep { address owner; Pair pair; }
    struct Flat { uint256 a; bool b; }
    string stored; string other; bytes raw; uint256[] ids; address[] owners; string[] names; Pair pair; Front front; Listed listed; Flat[] flats; uint256 number;
    function set(string calldata a, uint256 n) external { stored = a; other = a; raw = bytes(a); names.push(a); ids.push(n); owners.push(msg.sender); pair = Pair(n, a); front = Front(a, n, msg.sender); listed.ids.push(n); flats.push(Flat(n, true)); number = n; }
    function textOnly() external view returns (string memory) { return stored; }
    function one() external view returns (One memory) { return One(stored); }
    function pairStruct() external view returns (Pair memory) { return pair; }
    function frontStruct() external view returns (Front memory) { return front; }
    function listedStruct() external view returns (Listed memory) { return listed; }
    function deep() external view returns (Deep memory) { return Deep(msg.sender, pair); }
    function valueAndStruct() external view returns (uint256, Pair memory) { return (number, pair); }
    function valueAndFront() external view returns (uint256, Front memory) { return (number, front); }
    function valueAndDeep() external view returns (address, Deep memory) { return (msg.sender, Deep(msg.sender, pair)); }
    function twoTexts() external view returns (string memory, string memory) { return (stored, other); }
    function textAndList() external view returns (string memory, uint256[] memory) { return (stored, ids); }
    function listAndText() external view returns (uint256[] memory, string memory) { return (ids, stored); }
    function valueTwoTexts() external view returns (uint256, string memory, bool, bytes memory) { return (number, stored, number > 1, raw); }
    function valueAndNames() external view returns (uint256, string[] memory) { return (number, names); }
    function valueAndFlats() external view returns (uint256, Flat[] memory) { return (number, flats); }
    function valueAndOwners() external view returns (address, address[] memory) { return (msg.sender, owners); }
    function number64() external view returns (uint256, string memory) { return (64, stored); }
    function number96() external view returns (uint256, string memory) { return (96, stored); }
    function number128() external view returns (uint256, uint256, string memory) { return (128, number, stored); }
    function number32() external view returns (uint256, string memory) { return (32, stored); }
    function number32Alone() external view returns (uint256, uint256) { return (32, number); }
    function list64() external view returns (uint256[] memory) { uint256[] memory a = new uint256[](64); a[number] = number; return a; }
    function list32() external view returns (uint256[] memory) { uint256[] memory a = new uint256[](32); a[number] = number; return a; }
    function text64() external view returns (bytes memory) { bytes memory a = new bytes(64); a[number] = 0x61; return a; }
    function text96() external view returns (bytes memory) { bytes memory a = new bytes(96); a[number] = 0x61; return a; }
    function text300() external view returns (bytes memory) { bytes memory a = new bytes(320); a[number] = 0x61; return a; }
    function valueAndText64() external view returns (uint256, bytes memory) { bytes memory a = new bytes(64); a[number] = 0x61; return (number, a); }
    function valueAndList64() external view returns (uint256, uint256[] memory) { uint256[] memory a = new uint256[](64); a[number] = number; return (number, a); }
    function encoded() external view returns (bytes memory) { return abi.encode(number, stored); }
    function encodedTwice() external view returns (bytes memory) { return abi.encode(uint256(64), number, number); }
    function valueAndEncoded() external view returns (bool, bytes memory) { return (number > 1, abi.encode(number, stored)); }
    function echo(uint256 a, string calldata b) external pure returns (uint256, string memory) { return (a, b); }
    function echoBytes(bytes calldata b, bool c) external pure returns (bytes memory, bool) { return (b, c); }
    function lists(uint256 n) external view returns (uint256[] memory, bool) { uint256[] memory a = new uint256[](n); return (a, n > number); }
    function maybe(uint256 n) external view returns (bool, string memory) { if (n > number) return (false, ""); return (true, stored); }
    function maybeConstant(uint256 n) external view returns (bool, string memory) { if (n > number) return (false, "not enough of it"); return (true, stored); }
    function call(address a, bytes calldata b) external returns (bool, bytes memory) { return a.call(b); }
}
