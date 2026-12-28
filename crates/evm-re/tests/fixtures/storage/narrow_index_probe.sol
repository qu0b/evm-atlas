// SPDX-License-Identifier: MIT
pragma solidity >=0.8.0;

// Arrays with indexes of narrow types, passed to a library as storage pointers. If such an index
// is widened, optimized via-IR code checks one copy of it and computes the address from another one.
library Sets {
    struct Set {
        bytes32[] items;
        mapping(bytes32 => uint256) places;
    }

    function remove(Set storage set, bytes32 item) internal {
        uint256 place = set.places[item];
        if (place == 0) return;
        bytes32 last = set.items[set.items.length - 1];
        set.items[place - 1] = last;
        set.places[last] = place;
        delete set.places[item];
    }
}

// One contract with one function for each array. In larger ones solc may use the checked copy.
contract NarrowIndexProbe {
    using Sets for Sets.Set;

    uint256[2] internal before; // 0x0
    Sets.Set[3] internal sets; // 0x2, with the mapping of the first set at 0x3

    function remove(uint8 at, uint64 item) external {
        sets[uint256(at)].remove(bytes32(uint256(item)));
    }
}

contract NarrowLongIndexProbe {
    using Sets for Sets.Set;

    uint256 internal before; // 0x0
    Sets.Set[] internal sets; // 0x1

    function remove(uint8 at, uint64 item) external {
        sets[uint256(at)].remove(bytes32(uint256(item)));
    }
}

contract ShrinkingProbe {
    uint8[] internal bits; // 0x0

    // Clears what is left of the old elements, starting in the last slot of the new ones.
    function replace(uint8[] memory values) external {
        bits = values;
    }
}
