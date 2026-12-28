// SPDX-License-Identifier: MIT
// Repo-owned source for the `parameters` compiler matrix (solc 0.4.26 to 0.8.28). ABI coder v1 before 0.8.0,
// which copies arrays to memory without a look at the elements. Only their use can show the type.
pragma solidity >=0.4.22;

contract ArrayProbe {
    event Number(uint256 value);
    event Flag(bool value);
    event Word(bytes32 value);
    event List(address[] value);

    mapping(address => uint256) private paid;
    uint32 private age;

    // The second array lies at an address that depends on the length of the first.
    function pay(address[] memory to, uint256[] memory amounts) public {
        for (uint256 i = 0; i < to.length; i++) paid[to[i]] = amounts[i];
    }

    function mixed(bytes memory a, uint16[] memory b) public {
        emit Number(a.length);
        emit Number(b[2]);
    }

    function flags(bool[] memory a, bytes4[] memory b) public {
        emit Flag(a[0]);
        emit Word(b[1]);
    }

    function chosen(uint256 at, uint64[] memory list) public {
        emit Number(list[at]);
    }

    // Before 0.8, a difference is cleaned and its operands are not.
    function since(uint32[] memory times) public {
        age = uint32(block.timestamp) - times[0];
    }

    // The EVM ignores the upper bits of an address.
    function sizes(address[] memory list) public {
        address one = list[0];
        uint256 size;
        assembly {
            size := extcodesize(one)
        }
        emit Number(size);
    }

    // Copied from memory to memory as they are, whatever the type.
    function passedOn(address[] memory list) public {
        emit List(list);
    }

    function counted(address[] memory list) public {
        emit Number(list.length);
    }
}
