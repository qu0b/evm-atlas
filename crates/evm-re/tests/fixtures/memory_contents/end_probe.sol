// SPDX-License-Identifier: MIT
pragma solidity >=0.4.22;

contract Listener {
    function tell(uint256 kind, string memory text) public {}
}

/// Strings in memory that are encoded. Legacy solc copies them in place, looks for the word in which they end with
/// `to + length - (length & 31)`, and clears what is behind them there. After that, it loads the free pointer again.
contract EndProbe {
    event Said(uint256 kind, string text);
    string public name;

    function said(string memory text) public {
        emit Said(5, text);
    }

    function refused(bool ok, string memory text) public pure {
        require(ok, text);
    }

    function ask(Listener target, string memory text) public {
        target.tell(7, text);
    }

    /// The pointer is known here, as a number that depends on the length of the argument.
    function echo(string memory text) public pure returns (string memory) {
        return text;
    }
}
