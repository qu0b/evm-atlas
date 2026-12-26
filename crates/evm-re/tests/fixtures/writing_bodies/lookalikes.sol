// SPDX-License-Identifier: MIT
pragma solidity >=0.5.17;

interface Other { function number() external view returns (uint256); }

/// Functions that look like those of `Writes`, and do something that no body says.
contract Lookalikes {
    uint256 count;
    uint256 other;
    mapping(uint256 => uint256) values;
    event Many(uint256[] numbers);

    // The first three have a body in the meantime, see `calling_bodies`.
    function asksAfter(address a) external { count = 1; other = Other(a).number(); }
    function sends(address payable a) external { count = 1; a.transfer(1); }
    function calls(address a) external { count = 1; (bool ok, ) = a.call(""); require(ok); }
    function delegates(address a) external { count = 1; (bool ok, ) = a.delegatecall(""); require(ok); }
    function creates() external { count = 1; new Child(); }
    function ends(address payable a) external { count = 1; selfdestruct(a); }
    function fills(uint256 n) external { for (uint256 i = 0; i < n; i++) values[i] = 1; }
    function logs(uint256[] calldata a) external { emit Many(a); }
    function gasUsed() external { count = gasleft(); }
    /// The one without the difference.
    function sets(uint256 a) external { count = a; }
}
contract Child { uint256 public one = 1; }
