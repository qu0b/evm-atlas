// SPDX-License-Identifier: MIT
// Repo-owned source for the `parameters` compiler matrix (solc 0.4.26 to 0.8.28). ABI coder v1 before 0.8.0.
pragma solidity >=0.4.22;

contract ValueProbe {
    event Number(uint256 value);
    event Signed(int256 value);
    event Word(bytes32 value);
    event Flag(bool value);
    event Account(address value);
    event Text(string value);
    event Data(bytes value);

    uint256[2] private pair;

    function nothing() public {
        emit Number(1);
    }

    function numbers(uint8 a, uint64 b, uint256 c) public {
        emit Number(a);
        emit Number(b);
        emit Number(c);
    }

    function signed(int8 a, int24 b, int128 c) public {
        emit Signed(a);
        emit Signed(b);
        emit Signed(c);
    }

    function words(bytes4 a, bytes32 b) public {
        emit Word(a);
        emit Word(b);
    }

    function flags(address a, bool b) public {
        emit Account(a);
        emit Flag(b);
    }

    function texts(string memory a, uint256 b, bytes memory c) public {
        emit Text(a);
        emit Number(b);
        emit Data(c);
    }

    function numberList(uint256[] memory a, address b) public {
        emit Number(a[1]);
        emit Account(b);
    }

    // The check of the index is no check for a `bool`.
    function index(uint256 a) public {
        emit Number(pair[a]);
    }
}
