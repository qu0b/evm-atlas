// SPDX-License-Identifier: MIT
// Repo-owned source for the `parameters` compiler matrix (solc 0.6.12 to 0.8.39). Some of the parameters are never read. ABI
// coder v2 checks each value that is narrower than a word anyway, but no member of a struct or an array that stays in the
// calldata. It asks for the room of each of those, which shows where they are.
pragma solidity >=0.6.12;
pragma experimental ABIEncoderV2;

contract UnreadProbe {
    struct Key {
        address token;
        uint24 fee;
        address hook;
    }

    event Seen(address who, address what);

    function received(address operator, address from, uint256, uint256, bytes calldata data) external {
        require(data.length < 9);
        emit Seen(operator, from);
    }

    function swap(address who, Key calldata key, uint256, uint256) external {
        emit Seen(who, key.hook);
        emit Seen(who, key.token);
    }

    function mint(address who, uint16[3] calldata ages, uint256, uint256, address to) external {
        require(ages[0] < ages[2]);
        emit Seen(who, to);
    }

    // One struct is all there is.
    function lock(Key calldata key) external {
        emit Seen(key.token, key.hook);
    }

    function numbers(uint256, uint256, address who) external {
        emit Seen(who, who);
    }
}
