// SPDX-License-Identifier: MIT
pragma solidity >=0.4.21;

/// What a share is worth: words that are computed from a dozen others, one inside of the next.
contract FormulaProbe {
    uint256 supply;
    uint256 rate;
    uint256 start;
    uint256 end;
    uint256 fee;
    uint256 paidOut;
    mapping(address => uint256) balances;
    mapping(address => uint256) paid;
    mapping(address => uint256) rewards;

    function perShare() public view returns (uint256) {
        return paidOut + (block.timestamp - start) * rate * 1000000000000000000 / supply;
    }

    function earned(address a) public view returns (uint256) {
        return balances[a] * (paidOut + (block.timestamp - start) * rate * 1000000000000000000 / supply - paid[a]) / 1000000000000000000 + rewards[a];
    }

    function worth(uint256 n) public view returns (uint256) {
        uint256 total = address(this).balance + (block.timestamp - start) * rate - paidOut;
        return n * (total - total * fee / 10000) / supply;
    }

    function price(uint256 n, uint256 m) public view returns (uint256) {
        return ((((((n + supply) * rate + start) * m + end) * fee + paidOut) / (n + 1) + m) * 3 + n) / 7;
    }

    function isLate(uint256 n) public view returns (bool) {
        return ((((n + supply) * rate + start) * fee + end) / 10000 * n + paidOut) / 3 > block.timestamp;
    }

    function update(address a) public {
        rewards[a] = balances[a] * (paidOut + (block.timestamp - start) * rate * 1000000000000000000 / supply - paid[a]) / 1000000000000000000 + rewards[a];
        paid[a] = paidOut + (block.timestamp - start) * rate * 1000000000000000000 / supply;
    }
}
