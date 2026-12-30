// Results with a text from storage next to other values, and results that only look like that: a number that
// leads to another word, as the offset of a text does.
contract Between {
    struct Transfer { address to; uint256 value; bytes data; bool done; }
    struct Named { uint256 id; string name; }
    struct Two { string first; uint8 kind; string second; }

    mapping(uint256 => Transfer) public transfers;
    mapping(uint256 => Named) named;
    mapping(uint256 => Two) public twos;
    uint256[] list;

    function set(uint256 i, uint256 id, string name) public { named[i].id = id; named[i].name = name; list.push(id); }

    // Its text is always empty.
    function cleared(uint256 i) public returns (uint256, string) { delete named[i].name; return (named[i].id, named[i].name); }

    function constantText(uint256 i) public constant returns (uint256, string) { return (named[i].id, "ten bytes!"); }

    function withList(uint256 i) public constant returns (uint256, uint256[]) { return (named[i].id, list); }

    // Five and three words, always. 128 and 64 are numbers.
    function five(uint256 i) public constant returns (address, uint256, uint256, bool, uint256) {
        return (address(named[i].id), named[i].id, 128, named[i].id > 1, named[i].id);
    }
    function three(uint256 i) public constant returns (uint256, uint256, uint256) { return (64, named[i].id, named[i].id); }

    // The same on two paths.
    function fiveOnTwoPaths(uint256 i) public constant returns (address, uint256, uint256, bool, uint256) {
        if (named[i].id > 7) return (address(named[i].id), 1, 128, true, named[i].id);
        return (address(named[i].id), named[i].id, 128, named[i].id > 1, named[i].id);
    }
}
