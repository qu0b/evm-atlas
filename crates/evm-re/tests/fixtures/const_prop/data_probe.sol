// SPDX-License-Identifier: MIT
// Repo-owned source for the `cfa_const_prop` compiler matrix, compiled with `--optimize-runs 1`: the
// optimizer then stores the topic of `Moved` once behind the code and loads it with `CODECOPY`.
pragma solidity >=0.4.22 <0.9.0;

contract DataProbe {
    event Moved(address indexed from, address indexed to, uint256 value);

    mapping(address => uint256) private balances;

    function mint(uint256 value) external {
        balances[msg.sender] = value;
        emit Moved(address(0), msg.sender, value);
    }

    function burn(uint256 value) external {
        balances[msg.sender] = 0;
        emit Moved(msg.sender, address(0), value);
    }

    function move(address to, uint256 value) external {
        balances[to] = value;
        emit Moved(msg.sender, to, value);
    }

    // The same bytes as data: copied from the code, but not logged.
    function topic() external pure returns (bytes32) {
        return keccak256("Moved(address,address,uint256)");
    }
}
