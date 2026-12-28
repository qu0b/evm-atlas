// SPDX-License-Identifier: MIT
// Compiled with solc 0.8.13 and 0.8.28, and with 0.5.17 after renaming `fallback` to `function` and
// leaving out `Empty`.
pragma solidity ^0.8.13;

contract Callbacks {
    uint256 total;
    function ping(uint256 x) external {
        total += x;
    }
    fallback() external {
        if (msg.sig == 0x11223344) {
            total += 5;
            return;
        }
        require(msg.sig == 0x55667788 || msg.sig == 0x99aabbcc);
        total += 7;
    }
}

contract Lookalikes {
    uint256 total;
    address owner;
    address other;
    bytes4 expected;
    function ping(uint256 x) external {
        total += x;
    }
    fallback() external {
        require(msg.sig != 0xaaaaaaa1);
        if (msg.sig == 0xaaaaaaa2 || msg.sender == owner) {
            total += 5;
            return;
        }
        expected = 0xaaaaaaa4;
        (bool ok, ) = other.call(abi.encodeWithSelector(0xaaaaaaa3, 1));
        require(ok);
        require(msg.sig != expected);
    }
}

contract Admin {
    address impl;
    address admin;
    fallback() external payable {
        if (msg.sender == admin) {
            require(msg.sig == 0x3659cfe6);
            impl = address(uint160(total()));
        } else {
            (bool ok, bytes memory out) = impl.delegatecall(msg.data);
            require(ok);
            out;
        }
    }
    function total() private pure returns (uint256 x) {
        assembly {
            x := calldataload(4)
        }
    }
}

contract Assembly {
    uint256 total;
    fallback() external payable {
        bool hit;
        assembly {
            if eq(calldataload(0), 0xa619486e00000000000000000000000000000000000000000000000000000000) {
                mstore(0, sload(0)) return(0, 32)
            }
            calldatacopy(0, 0, 100) let s := div(mload(0), 0x100000000000000000000000000000000000000000000000000000000) hit := or(eq(s, 0x29a5f2f6), eq(s, 0x299e5660))
        }
        require(hit);
        total = 1;
    }
}

contract Locked {
    uint256 lock;
    fallback() external payable {
        require(lock == 0);
        lock = 1;
        if (msg.sig == 0x150b7a02) {
            lock = 2;
        } else {
            require(msg.sig == 0xf23a6e61);
            lock = 3;
        }
    }
}

contract Empty {
    uint256 total;
    function ping(uint256 x) external {
        total += x;
    }
    receive() external payable {
        if (msg.sig != 0x00000000) {
            total += 1;
        }
    }
}
