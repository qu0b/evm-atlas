// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity >=0.8.0;

contract Structs {
    struct Position { address owner; uint96 amount; bool open; }
    struct Pair { uint256 a; uint256 b; }

    Position public first;
    Position[] internal positions;
    Pair[] internal pairs;
    string[] internal names;

    function position() external view returns (Position memory) { return first; }
    // Elements of several words, and results with more than one dynamic part, are not understood.
    function allPositions() external view returns (Position[] memory) { return positions; }
    function allPairs() external view returns (Pair[] memory) { return pairs; }
    function allNames() external view returns (string[] memory) { return names; }
    function named() external view returns (uint256, string memory) { return (pairs.length, names[0]); }
}
