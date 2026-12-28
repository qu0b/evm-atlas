// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.20;

/// Loops, internal calls from several places, a modifier, an event, two errors, and storage of each kind.
contract Reordered {
    struct Offer {
        address seller;
        uint96 price;
        uint256[] bids;
    }

    event Bought(uint256 indexed id, address indexed buyer, uint256 price);
    error TooCheap(uint256 id, uint256 price);
    error Closed();

    address public immutable owner = msg.sender;
    bool internal closed;
    uint256[4] internal totals;
    mapping(uint256 => Offer) internal offers;
    mapping(address => mapping(uint256 => uint256)) public paid;
    string public note;

    modifier open() {
        if (closed) revert Closed();
        _;
    }

    function offer(uint256 id, uint96 price) external open {
        offers[id].seller = msg.sender;
        offers[id].price = _least(price, 1 ether);
    }

    function buy(uint256 id) external payable open {
        Offer storage o = offers[id];
        if (msg.value < o.price) revert TooCheap(id, o.price);
        o.bids.push(msg.value);
        paid[msg.sender][id] += msg.value;
        totals[id % 4] += msg.value;
        emit Bought(id, msg.sender, o.price);
    }

    function close(string calldata why) external {
        require(msg.sender == owner, "not the owner");
        closed = true;
        note = why;
    }

    function total() external view returns (uint256 sum) {
        for (uint256 i; i < 4; i++) sum += totals[i];
    }

    function best(uint256 id) external view returns (uint256 most) {
        uint256[] storage bids = offers[id].bids;
        for (uint256 i; i < bids.length; i++) if (bids[i] > most) most = bids[i];
    }

    function sweep(address payable to) external {
        require(msg.sender == owner, "not the owner");
        (bool ok, ) = to.call{value: address(this).balance}("");
        require(ok);
    }

    function _least(uint96 a, uint96 b) private pure returns (uint96) {
        return a < b ? a : b;
    }
}
