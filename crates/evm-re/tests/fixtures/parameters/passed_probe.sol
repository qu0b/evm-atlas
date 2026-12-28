// SPDX-License-Identifier: MIT
// Repo-owned source for the `parameters` compiler matrix (solc 0.6.12 to 0.8.39). ABI coder v2 checks what it decodes.
// But a list that an external function passes on to an internal one is copied from the calldata to memory, and without
// via-IR nothing checks its elements then.
pragma solidity >=0.6.9;
pragma experimental ABIEncoderV2;

contract PassedProbe {
    enum Choice {
        A,
        B,
        C
    }

    event Number(uint256 value);
    event Word(bytes32 value);

    mapping(address => uint256) private paid;
    mapping(uint256 => uint256) private marks;

    function payAll(address[] calldata to, uint256 amount) external {
        pay(to, amount);
    }

    function markAll(uint256[] calldata words, address who) external {
        mark(words, paid[who]);
    }

    function report(uint16[] calldata ages, bytes4[] calldata names) external {
        log(ages, names);
    }

    // The code checks an enum where it uses one, too.
    function chooseAll(Choice[] calldata choices, address who) external {
        choose(choices, who);
    }

    // The elements are read from the calldata, and checked.
    function readHere(address[] calldata to, uint256 amount) external {
        for (uint256 i = 0; i < to.length; i++) paid[to[i]] = amount;
    }

    // Only the length is used.
    function count(address[] calldata to) external {
        size(to);
    }

    function pay(address[] memory to, uint256 amount) private {
        for (uint256 i = 0; i < to.length; i++) paid[to[i]] = amount;
    }

    function mark(uint256[] memory words, uint256 value) private {
        for (uint256 i = 0; i < words.length; i++) marks[words[i]] = value;
    }

    function log(uint16[] memory ages, bytes4[] memory names) private {
        emit Number(ages[1]);
        emit Word(names[0]);
    }

    function choose(Choice[] memory choices, address who) private {
        for (uint256 i = 0; i < choices.length; i++) if (choices[i] == Choice.B) paid[who] = i;
    }

    function size(address[] memory to) private {
        emit Number(to.length);
    }
}
