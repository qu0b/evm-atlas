// SPDX-License-Identifier: MIT
// Repo-owned source for the `revert_errors` compiler matrix (solc >= 0.4.22).
pragma solidity >=0.4.22;

contract StringProbe {
    uint256 private total;

    function fixedReason(uint256 v) external {
        require(v > 10, "value is below the minimum of ten");
        total = v;
    }

    function dynamicReason(uint256 v) external view returns (uint256) {
        bytes memory reason = new bytes(v);
        require(total > v, string(reason));
        return total;
    }

    // Fails without any data.
    function noReason(uint256 v) external pure returns (uint256) {
        require(v > 3);
        return v;
    }

    function interfaceId(bytes4 id) external pure returns (bool) {
        return id == 0x01ffc9a7;
    }
}
