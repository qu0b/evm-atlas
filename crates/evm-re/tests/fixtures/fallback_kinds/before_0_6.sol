// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity >=0.4.11 <0.6.0;

contract Base { uint256 n; function ping() public { n++; } }
contract OldNone is Base {}
contract OldPayable is Base { function() external payable { n += msg.value; } }
contract OldUnpaid is Base { function() external { n += 1; } }
contract OldOnlyWithoutData is Base { function() external payable { require(msg.data.length == 0); n += 1; } }
contract OldTwoBytes is Base { function() external { require(msg.data.length == 2); n += 1; } }
contract OldBranch is Base { function() external payable { if (msg.data.length == 0) n += 1; else n += 5; } }
