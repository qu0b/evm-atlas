// SPDX-License-Identifier: MIT
pragma solidity >=0.8.4;
interface Listener { function tell(uint kind, string calldata text) external; }
/// Data that begins with constants, and has strings behind them whose lengths only a run tells.
contract StringProbe {
    error Refused(uint kind, string reason);
    event Said(uint kind, string text);
    string public name;
    function said(string memory text) public { emit Said(5, text); }
    function refused(string memory text) public pure { revert Refused(6, text); }
    function ask(Listener target, string memory text) public { target.tell(7, text); }
    /// The length comes from storage, and is loaded again for the copy.
    function saidName() public { emit Said(8, name); }
}
