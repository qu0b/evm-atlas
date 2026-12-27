// SPDX-License-Identifier: MIT
// Repo-owned source for the `keys_at_hashes` compiler matrix. `matrix.txt` has the runtime code.
pragma solidity ^0.8.20;

struct Item {
    uint8 kind;
    address owner;
}

struct Request {
    string name;
    string id;
    uint256 amount;
}

// A struct at the plain hash of a text, as diamonds place it. With via-IR, a function copies each key, so the
// block that hashes knows neither its address nor its length.
contract KeysAtHashProbe {
    struct Main {
        mapping(string => Item) items; // hash + 0
        mapping(string => string[]) lists; // hash + 1
        mapping(string => mapping(string => uint256)) nested; // hash + 2
    }

    function main() private pure returns (Main storage $) {
        bytes32 slot = keccak256("probe.main");
        assembly {
            $.slot := slot
        }
    }

    function owner(Request memory r) external view returns (address) {
        return main().items[r.name].owner;
    }

    function count(Request memory r) external view returns (uint256) {
        return main().lists[r.id].length;
    }

    function amount(Request memory r) external view returns (uint256) {
        return main().nested[r.name][r.id];
    }
}

// Addresses that end with a text. None of them belongs to a mapping.
contract TextProbe {
    function read(bytes32 slot) private view returns (uint256 x) {
        assembly {
            x := sload(slot)
        }
    }

    function whole(Request memory r) external view returns (uint256) {
        return read(keccak256(abi.encodePacked(r.name, "a text that has exactly 32 bytes")));
    }

    function padded(Request memory r) external view returns (uint256) {
        return read(keccak256(abi.encodePacked(r.name, "this one has only 28 of them")));
    }

    function short(Request memory r) external view returns (uint256) {
        return read(keccak256(abi.encodePacked(r.id, ".owner")));
    }
}
