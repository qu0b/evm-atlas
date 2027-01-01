// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/// Functions that look like those in places.sol and do something that no body says.
contract Lookalikes {
    uint8[] small;
    uint256[] numbers;
    uint256 limit;

    // The element is a part of a word that depends on the argument.
    function smallAt(uint256 i) external view returns (uint8) { return small[i]; }
    // Words that are not told apart from others.
    function baseFee() external view returns (uint256) { return block.basefee; }
    function random() external view returns (uint256) { return block.prevrandao; }
    function transient(uint256 slot) external view returns (uint256 word) { assembly { word := tload(slot) } }
    function sizeOf(address who) external view returns (uint256) { return who.code.length; }
    function gasBefore() external view returns (uint256) { return gasleft(); }
    // An effect before the end.
    function counted(uint256 i) external returns (uint256) { limit += 1; return numbers[i]; }
    // The same as the ones above, without the difference.
    function numberAt(uint256 i) external view returns (uint256) { return numbers[i]; }
}
