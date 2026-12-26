// SPDX-License-Identifier: MIT
pragma solidity >=0.5.0;
/// Errors and events with texts that do not fill whole words.
contract TextProbe {
    event Said(uint indexed id, uint from, string text);
    /// solc copies the text and leaves the bytes behind it as they are.
    function long(uint a) public pure { require(a == 7, "only seven is allowed as the first number here"); }
    /// All of them can end with the same code.
    function three(uint a, uint b) public pure {
        require(a != 1, "first must not be one");
        require(a != b, "both are the same number");
        require(b != 2, "second must not be two");
    }
    /// The word behind the text is cleared.
    function said(uint id, string calldata text) external { emit Said(id, 5, text); }
}
