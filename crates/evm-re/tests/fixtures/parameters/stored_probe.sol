// SPDX-License-Identifier: MIT
// Repo-owned source for the `parameters` compiler matrix (solc 0.6.12 to 0.8.39). `list = values` copies a whole list from
// the calldata to storage. Up to 0.8.31 and without via-IR, the loop that solc writes for it clears the unused bits of each
// element, but checks none, although ABI coder v2 rejects such a value wherever else it reads one.
pragma solidity >=0.6.12;
pragma experimental ABIEncoderV2;

contract StoredProbe {
    enum Choice {
        A,
        B,
        C
    }

    address[] private route;
    uint256[] private words;
    uint16[] private ages;
    Choice[] private choices;
    mapping(address => bool[]) private flags;
    address[3] private trio;
    address[2][] private pairs;

    struct Team {
        address[2] heads;
        uint256[] shares;
    }
    address[2] private heads;

    struct Labels {
        uint256 count;
        bytes4[] names;
    }
    Labels private labels;

    function setRoute(address[] calldata to, uint256 amount) external {
        route = to;
        words.push(amount);
    }

    function setWords(uint256[] calldata values) external {
        words = values;
    }

    function setAges(uint16[] calldata values, bytes4[] calldata names) external {
        ages = values;
        labels.names = names;
    }

    function setChoices(Choice[] calldata values) external {
        choices = values;
    }

    function setFlags(bool[] calldata values) external {
        flags[msg.sender] = values;
    }

    // A list of constant size is among the parameters.
    function setTrio(address[3] calldata values, uint256 amount) external {
        trio = values;
        words.push(amount);
    }

    // The same inside of other data.
    function setHeads(Team calldata team) external {
        heads = team.heads;
        words = team.shares;
    }

    function setPairs(address[2][] calldata values) external {
        pairs = values;
    }

    // The source converts these words, and the loop is its own.
    function convertAll(uint256[] calldata values) external {
        for (uint256 i = 0; i < values.length; i++) route.push(address(uint160(values[i])));
    }

    function convertThree(uint256[3] calldata values) external {
        for (uint256 i = 0; i < 3; i++) trio[i] = address(uint160(values[i]));
    }
}
