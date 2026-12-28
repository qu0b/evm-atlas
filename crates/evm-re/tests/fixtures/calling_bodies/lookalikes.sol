// SPDX-License-Identifier: MIT
pragma solidity >=0.6.12;

interface Other { function ping() external; }

/// Functions that look like those of `Calls`, and do something that no body says.
contract Lookalikes {
    uint256 count;
    event Data(bytes data);

    function limited(address a) external { (bool ok, ) = a.call{gas: 5000}(""); require(ok); }
    function limitedPing(Other a) external { a.ping{gas: 5000}(); }
    function data(address a) external { (bool ok, bytes memory d) = a.call(""); require(ok); emit Data(d); }
    function size(address a) external { (, bytes memory d) = a.call(""); count = d.length; }
    function empty(address a) external { (, bytes memory d) = a.call(""); if (d.length == 0) count = 1; }
    /// Many tokens return nothing.
    function maybe(address a) external { (bool ok, bytes memory d) = a.call(""); require(ok && (d.length == 0 || abi.decode(d, (bool)))); }
    /// Only one size is different.
    function one(address a) external { a.call(""); assembly { if eq(returndatasize(), 1234) { sstore(count.slot, 1) } } }
    function part(address a) external { (bool ok, ) = a.call(""); if (!ok) { assembly { if lt(returndatasize(), 4) { revert(0, 0) } returndatacopy(0, 0, 4) revert(0, 4) } } }
    /// The data of the first call, and not of the last.
    function first(address a, address b) external { (bool ok, bytes memory d) = a.call(""); b.call(""); if (!ok) { assembly { revert(add(d, 32), mload(d)) } } }
    function returns_(address a) external { a.call(""); assembly { returndatacopy(0, 0, returndatasize()) return(0, returndatasize()) } }
    function delegates(address a) external { (bool ok, ) = a.delegatecall(""); require(ok); }
    /// The one without the difference.
    function plain(address a) external { (bool ok, ) = a.call(""); require(ok); }
}
