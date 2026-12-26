// SPDX-License-Identifier: MIT
// Repo-owned source for the `parameters` compiler matrix (solc 0.6.12 to 0.8.28).
pragma solidity >=0.6.0;
pragma experimental ABIEncoderV2;

contract MemberProbe {
    enum Choice {
        First,
        Second,
        Third
    }

    struct Order {
        Choice choice;
        bytes data;
    }

    struct Limit {
        uint256 amount;
        address[] accounts;
    }

    uint256 private total;
    Choice private last;

    function choose(Choice a, address b) public {
        require(b == msg.sender);
        if (a == Choice.Second) total += 1;
    }

    function chooseAll(Choice[] memory a) public {
        last = a[0];
    }

    // No decoder rejects this number.
    function convert(uint256 a, address b) public {
        require(b == msg.sender);
        last = Choice(a);
    }

    function below(uint256 a, address b) public {
        require(b == msg.sender);
        require(a < 100, "too large");
        total = a;
    }

    // The first member is compared with a small number, as a length can be.
    function order(Order memory a) public {
        require(a.data.length == 7);
        last = a.choice;
    }

    function limit(Limit memory a) public {
        require(a.amount > 3);
        total = a.accounts.length;
    }

    // Two decoders with a loop each, and the last parameter is behind both.
    function loops(uint256[] memory a, bytes16[2] memory b, bytes memory c) public {
        last = Choice(a[0]);
        require(b[0] == b[1]);
        total = uint256(keccak256(c));
    }

    // Both checks are part of the source.
    function narrow(uint256 a, address b) public {
        require(b == msg.sender);
        total = a;
        require(a == uint128(a));
    }
}
