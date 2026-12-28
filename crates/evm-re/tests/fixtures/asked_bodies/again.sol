// SPDX-License-Identifier: MIT
// Repo-owned source for the `asked_bodies` compiler matrix: functions that ask the same thing more than once. A `view`
// function can answer something else the second time. It sees how much gas it has, and that a slot which was read
// before costs less.
pragma solidity >=0.5.0;

interface Priced {
    function price() external view returns (uint256);
}

contract Again {
    Priced internal shop;
    uint256 internal paid;

    function buy(uint256 most) external {
        if (shop.price() <= most) paid = shop.price();
    }

    function steady() external view returns (uint256) {
        require(shop.price() == shop.price(), "changed");
        return paid;
    }

    // Counterexample: one answer, used twice.
    function kept(uint256 most) external {
        uint256 price = shop.price();
        if (price <= most) paid = price;
    }

    // `block.coinbase` is an `address payable`, which does not convert to a number.
    function producer(uint256 x) external view returns (uint256) {
        return uint256(uint160(address(block.coinbase))) ^ x;
    }
}
