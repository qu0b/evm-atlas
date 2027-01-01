// SPDX-License-Identifier: MIT
pragma solidity >=0.6.0;

interface Asked {
    function number() external view returns (uint256);
}

/// Each of these asks another contract, but not as `_ask` does.
contract Lookalikes {
    uint256 total;

    function caught(address who) external view returns (uint256) {
        try Asked(who).number() returns (uint256 n) {
            return n;
        } catch {
            return 7;
        }
    }

    function ownError(address who) external view returns (uint256) {
        (bool ok, bytes memory data) = who.staticcall(abi.encodeWithSignature("number()"));
        require(ok, "failed");
        return abi.decode(data, (uint256));
    }

    function limited(address who) external view returns (uint256) {
        return Asked(who).number{gas: 5000}();
    }

    function ignored(address who) external view returns (uint256 word) {
        assembly {
            mstore(0, shl(224, 0x8381f58a))
            pop(staticcall(gas(), who, 0, 4, 0, 32))
            word := mload(0)
        }
    }

    function anySize(address who) external view returns (uint256 word) {
        assembly {
            mstore(0, shl(224, 0x8381f58a))
            if iszero(staticcall(gas(), who, 0, 4, 0, 32)) {
                returndatacopy(0, 0, returndatasize())
                revert(0, returndatasize())
            }
            word := mload(0)
        }
    }

    function otherSize(address who) external view returns (uint256 word) {
        assembly {
            mstore(0, shl(224, 0x8381f58a))
            if iszero(staticcall(gas(), who, 0, 4, 0, 32)) {
                returndatacopy(0, 0, returndatasize())
                revert(0, returndatasize())
            }
            if lt(returndatasize(), 31) { revert(0, 0) }
            word := mload(0)
        }
    }

    function exactSize(address who) external view returns (uint256 word) {
        assembly {
            mstore(0, shl(224, 0x8381f58a))
            if iszero(staticcall(gas(), who, 0, 4, 0, 32)) {
                returndatacopy(0, 0, returndatasize())
                revert(0, returndatasize())
            }
            if iszero(eq(returndatasize(), 32)) { revert(0, 0) }
            word := mload(0)
        }
    }

    function size(address who) external view returns (uint256 word) {
        assembly {
            mstore(0, shl(224, 0x8381f58a))
            if iszero(staticcall(gas(), who, 0, 4, 0, 32)) {
                returndatacopy(0, 0, returndatasize())
                revert(0, returndatasize())
            }
            if lt(returndatasize(), 32) { revert(0, 0) }
            word := returndatasize()
        }
    }

    function halfError(address who) external view returns (uint256 word) {
        assembly {
            mstore(0, shl(224, 0x8381f58a))
            if iszero(staticcall(gas(), who, 0, 4, 0, 32)) {
                returndatacopy(0, 0, returndatasize())
                revert(4, returndatasize())
            }
            if lt(returndatasize(), 32) { revert(0, 0) }
            word := mload(0)
        }
    }

    function changedError(address who) external view returns (uint256 word) {
        assembly {
            mstore(0, shl(224, 0x8381f58a))
            if iszero(staticcall(gas(), who, 0, 4, 0, 32)) {
                returndatacopy(0, 0, returndatasize())
                mstore(0, 1)
                revert(0, returndatasize())
            }
            if lt(returndatasize(), 32) { revert(0, 0) }
            word := mload(0)
        }
    }

    function emptyError(address who) external view returns (uint256 word) {
        assembly {
            mstore(0, shl(224, 0x8381f58a))
            if iszero(staticcall(gas(), who, 0, 4, 0, 32)) { revert(0, 0) }
            if lt(returndatasize(), 32) { revert(0, 0) }
            word := mload(0)
        }
    }

    function codeOfAnother(address who, address another) external view returns (uint256 word) {
        assembly {
            if iszero(extcodesize(another)) { revert(0, 0) }
            mstore(0, shl(224, 0x8381f58a))
            if iszero(staticcall(gas(), who, 0, 4, 0, 32)) {
                returndatacopy(0, 0, returndatasize())
                revert(0, returndatasize())
            }
            if lt(returndatasize(), 32) { revert(0, 0) }
            word := mload(0)
        }
    }

    function codeIsRefused(address who) external view returns (uint256 word) {
        assembly {
            if extcodesize(who) { revert(0, 0) }
            mstore(0, shl(224, 0x8381f58a))
            if iszero(staticcall(gas(), who, 0, 4, 0, 32)) {
                returndatacopy(0, 0, returndatasize())
                revert(0, returndatasize())
            }
            if lt(returndatasize(), 32) { revert(0, 0) }
            word := mload(0)
        }
    }

    /// This one does the same as `_ask`, and `emptyError` the same as `_askSilently`.
    function same(address who) external view returns (uint256 word) {
        assembly {
            mstore(0, shl(224, 0x8381f58a))
            if iszero(staticcall(gas(), who, 0, 4, 0, 32)) {
                returndatacopy(0, 0, returndatasize())
                revert(0, returndatasize())
            }
            if lt(returndatasize(), 32) { revert(0, 0) }
            word := mload(0)
        }
    }

    /// The word is what was in memory before, if the call returns less.
    function recovered(bytes32 hash, uint8 v, bytes32 r, bytes32 s) external pure returns (address) {
        return ecrecover(hash, v, r, s);
    }
}
