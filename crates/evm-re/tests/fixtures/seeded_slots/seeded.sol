// SPDX-License-Identifier: MIT
pragma solidity >=0.8.4;

/// Mappings of hand-written code: the hash of a key and a constant, in words that overlap in memory.
contract Seeded {
    uint256 public total;
    address public owner;
    mapping(address => uint256) public plain;

    uint256 private constant ONE_KEY = 0x51ced0a1;
    uint256 private constant TWO_KEYS = 0x9b7c33e5;
    uint256 private constant BEHIND_AN_ID = 0x1f2e3d4c5b6a7988;
    uint256 private constant AT_THE_TOP = 0x6d3e2a1b7c5f4e3d << 192;

    function put(uint256 amount) external {
        assembly {
            mstore(0x0c, ONE_KEY)
            mstore(0x00, caller())
            sstore(keccak256(0x0c, 0x20), amount)
        }
        total += amount;
    }

    function balance(address who) external view returns (uint256 result) {
        assembly {
            mstore(0x0c, ONE_KEY)
            mstore(0x00, who)
            result := sload(keccak256(0x0c, 0x20))
        }
    }

    /// The second hash is behind a branch and takes what is left of the constant.
    function move(address to, uint256 amount) external {
        assembly {
            mstore(0x0c, ONE_KEY)
            mstore(0x00, caller())
            let from := keccak256(0x0c, 0x20)
            let left := sload(from)
            if gt(amount, left) {
                mstore(0x00, 0x8f2d1a3c)
                revert(0x1c, 0x04)
            }
            sstore(from, sub(left, amount))
            mstore(0x00, to)
            let at := keccak256(0x0c, 0x20)
            sstore(at, add(sload(at), amount))
        }
    }

    function allow(address spender, uint256 amount) external {
        assembly {
            mstore(0x20, spender)
            mstore(0x0c, TWO_KEYS)
            mstore(0x00, caller())
            sstore(keccak256(0x0c, 0x34), amount)
        }
    }

    function give(address to, uint256 id, uint256 amount) external {
        assembly {
            mstore(0x20, BEHIND_AN_ID)
            mstore(0x14, to)
            mstore(0x00, id)
            sstore(keccak256(0x00, 0x40), amount)
        }
    }

    function count(address who) external {
        assembly {
            mstore(0x1c, AT_THE_TOP)
            mstore(0x00, who)
            let at := keccak256(0x0c, 0x1c)
            sstore(at, add(sload(at), 1))
        }
    }

    function set(address who, uint256 amount) external {
        plain[who] = amount;
    }
}
