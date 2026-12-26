// SPDX-License-Identifier: MIT
// Repo-owned source for the `immutable_branches` compiler matrix (solc >= 0.8.5).
pragma solidity >=0.8.5;

/// The constructor decides which side of these conditions runs, so the code of one deployment never shows the other
/// one. Both flags of the fixture are true and both fees are 5, but they are different variables.
contract ImmutableBranchesProbe {
    event Bought(uint256 amount);
    event Sold(uint256 amount);
    event Closed(uint256 amount);

    uint256 public total;
    mapping(address => uint256) public paid;

    bool private immutable buying;
    bool private immutable selling;
    uint256 private immutable buyFee;
    uint256 private immutable sellFee;
    uint256 private immutable rounds;
    uint256 private immutable divisor;
    address private immutable treasury;

    constructor(uint256[7] memory v) {
        (buying, selling, treasury) = (v[0] != 0, v[1] != 0, address(uint160(v[2])));
        (buyFee, sellFee, rounds, divisor) = (v[3], v[4], v[5], v[6]);
    }

    function trade(uint256 amount) external {
        if (buying) {
            if (selling) emit Bought(amount);
            else emit Sold(amount);
        } else {
            emit Closed(amount);
        }
    }

    function fee(bool isBuy, uint256 amount) external view returns (uint256) {
        unchecked {
            return amount * (isBuy ? buyFee : sellFee);
        }
    }

    function repeat(uint256 x) external {
        unchecked {
            for (uint256 i; i < rounds; ++i) x = x * 3 + 1;
        }
        total = x;
    }

    // Panics if the constructor got a zero.
    function split(uint256 amount) external view returns (uint256) {
        return amount / divisor;
    }

    function collect() external {
        if (treasury == address(0)) total = 1;
        else paid[treasury] = 2;
    }

    // Counterexample: a literal decides this branch in every deployment.
    function never(uint256 amount) external {
        if (type(uint256).max == 0) emit Closed(amount);
        total = 3;
    }
}
