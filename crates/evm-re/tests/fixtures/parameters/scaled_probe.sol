// SPDX-License-Identifier: MIT
// Repo-owned source for the `parameters` compiler matrix (solc 0.7.6 to 0.8.39).
// The first member of a struct is where the length of a list would be, and a length times 32 is the size of its elements.
pragma solidity >=0.7.0;
pragma experimental ABIEncoderV2;

contract ScaledProbe {
    struct Order { uint64 amount; address to; uint128 limit; bytes note; }
    struct Bid { uint256 amount; address to; bytes note; }
    struct Row { address to; uint256 amount; }
    struct Book { uint64 factor; Row[] rows; bytes note; }

    event Filled(uint256 amount, address to, uint128 limit, bytes note);
    event Listed(uint256 amount, address to);

    function scaled(Order calldata order) external {
        emit Filled(uint256(order.amount) * 32, order.to, order.limit, order.note);
    }

    // As code does that swaps the order of the bytes.
    function shifted(Order calldata order) external {
        uint64 swapped = (order.amount & 0xff00ff00ff00ff00) >> 8 | (order.amount & 0x00ff00ff00ff00ff) << 8;
        emit Filled(swapped, order.to, order.limit, order.note);
    }

    function wide(Bid calldata bid) external {
        emit Filled(bid.amount << 8, bid.to, 0, bid.note);
    }

    function plain(Order calldata order) external {
        emit Filled(order.amount, order.to, order.limit, order.note);
    }

    // Lists, also as the first member of a struct, and the source multiplies their lengths.
    function rows(Row[] calldata list) external {
        for (uint256 i = 0; i < list.length; i++) emit Listed(list[i].amount + list.length * 64, list[i].to);
    }

    function words(uint256[] calldata list, uint256 factor) external {
        uint256 total = list.length * 32;
        for (uint256 i = 0; i < list.length; i++) total += list[i] * factor;
        emit Listed(total, msg.sender);
    }

    function book(Book calldata all) external {
        for (uint256 i = 0; i < all.rows.length; i++) {
            emit Listed(all.rows[i].amount + uint256(all.factor) * 64, all.rows[i].to);
        }
        emit Filled(0, msg.sender, 0, all.note);
    }
}
