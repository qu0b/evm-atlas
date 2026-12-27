// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity >=0.5.0;

contract Encodings {
    enum Phase { Idle, Open, Closed }

    uint256 internal full;

    // A text whose size is known, among other results.
    function flagAndText() public view returns (bool, string memory) { return (full > 1, "ten bytes."); }
    function textAndWord() public view returns (bytes memory, uint256) { return (abi.encode(full, true), full); }
    function twoTexts() public pure returns (string memory, string memory) { return ("first text", "second text"); }
    function flagAndLetter() public view returns (bool, string memory) { return (full > 1, "x"); }
    // Numbers that could be the offset of a text, if there was one.
    function twoNumbers() public view returns (uint256, uint256) { return (64, full); }

    // ABI coder v1 copies elements as they are, v2 cleans them.
    function flags() public view returns (bool[3] memory r) { r[1] = full > 1; }
    function senders() public view returns (address[2] memory r) { r[1] = msg.sender; }
    function wordFromMemory() public view returns (uint256) { uint256[2] memory r; r[1] = full; return r[full]; }

    // Enums are checked, not cleaned.
    function phaseOf(uint256 x) public pure returns (Phase) { return Phase(x); }
    function phases(uint256 x) public pure returns (Phase[2] memory r) { r[1] = Phase(x); }
    function smallNumber(uint256 x) public pure returns (uint256) { require(x < 3); return x; }
}
