// SPDX-License-Identifier: MIT
// Repo-owned source for the `parameters` compiler matrix (solc 0.7.6 to 0.8.39). Data of unknown size in the
// elements of a list: its offsets count from the element, and not from the list.
pragma solidity >=0.7.0;
pragma experimental ABIEncoderV2;

contract CallProbe {
    struct Call { address to; bytes data; }
    struct Step { address to; uint256 value; bytes data; }
    struct Batch { uint256 nonce; Call[] calls; }

    uint256 total;

    function multicall(Call[] calldata calls) external {
        for (uint256 i = 0; i < calls.length; i++) {
            (bool ok, ) = calls[i].to.call(calls[i].data);
            require(ok);
        }
    }

    function steps(Step[] calldata list, uint256 limit) external {
        for (uint256 i = 0; i < list.length; i++) {
            require(list[i].to != msg.sender && list[i].value < limit * 3);
            total += list[i].data.length + list[i].value;
        }
    }

    function batch(Batch calldata all) external {
        total = all.nonce;
        for (uint256 i = 0; i < all.calls.length; i++) {
            require(all.calls[i].to != msg.sender);
            total += uint256(keccak256(all.calls[i].data));
        }
    }

    function texts(bytes[][] calldata lists) external {
        total = uint256(keccak256(lists[0][1]));
    }
}
