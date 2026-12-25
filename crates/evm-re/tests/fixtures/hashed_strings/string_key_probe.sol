// SPDX-License-Identifier: MIT
// Repo-owned source for the `hashed_strings` compiler matrix: strings hashed as keys of the mapping at
// slot 0, and strings hashed on their own (solc >= 0.4.22).
pragma solidity >=0.4.22;

contract StringKeyProbe {
    mapping(string => uint256) private byName; // 0
    mapping(bytes => mapping(address => uint256)) private byData; // 1

    function setName(string memory name, uint256 v) public {
        byName[name] = v;
    }

    function setData(bytes memory data, uint256 v) public {
        byData[data][msg.sender] = v;
    }
}

// The slots are hashes of the strings alone, so there is no variable at slot 0.
contract StringSlotProbe {
    function setName(string memory name, uint256 v) public {
        bytes32 p = keccak256(bytes(name));
        assembly {
            sstore(p, v)
        }
    }

    function setPacked(string memory a, string memory b, uint256 v) public {
        bytes32 p = keccak256(abi.encodePacked(a, b));
        assembly {
            sstore(p, v)
        }
    }
}

// Slots that are chosen by hand, and mappings that only have constant keys.
contract ConstantHashProbe {
    bytes32 private constant FEE = keccak256("evm-atlas.fee");

    address private owner; // 0
    address private spare; // 1
    mapping(uint256 => uint256) private limits; // 2

    function setFee(uint256 v) public {
        bytes32 p = FEE;
        assembly {
            sstore(p, v)
        }
        owner = msg.sender;
    }

    function setLimits(uint256 v) public {
        limits[0] = v;
        limits[7] = v;
    }
}
