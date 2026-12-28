// SPDX-License-Identifier: MIT
// Repo-owned source for the `parameters` compiler matrix (solc 0.6.12 to 0.8.28), with ABI coder v2.
pragma solidity >=0.6.0;
pragma experimental ABIEncoderV2;

contract StructProbe {
    struct Pair {
        uint128 amount;
        address owner;
    }

    struct Order {
        address maker;
        uint64 amount;
        bytes data;
    }

    event Number(uint256 value);
    event Account(address value);
    event Data(bytes value);

    function inPlace(Pair memory a, bool b) public {
        emit Number(a.amount);
        emit Account(a.owner);
        if (b) emit Number(1);
    }

    function order(Order memory a, int24 b) public {
        emit Number(a.amount);
        emit Account(a.maker);
        emit Data(a.data);
        if (b > 0) emit Number(1);
    }

    function pairs(Pair[] memory a) public {
        emit Number(a[0].amount);
        emit Account(a[0].owner);
    }

    function accounts(address[] memory a, bytes[] memory b) public {
        emit Account(a[0]);
        emit Data(b[0]);
    }

    // A conversion is not the type: a decoder that checks would have rejected other values.
    function converted(uint256 a, uint256 b) public {
        emit Number(uint8(a));
        emit Account(address(uint160(b)));
    }

    // Never read, so nothing checks it, and that is only possible for a type with all bits.
    function unread(uint256, address b) public {
        emit Account(b);
    }
}
