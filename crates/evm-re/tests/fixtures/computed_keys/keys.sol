// SPDX-License-Identifier: MIT
pragma solidity >=0.4.22;

/// Every mapping is written with any key, and read with a constant one. The optimizer computes the slot of that element,
/// and the only trace of the key is how it is written: `bytes4(0x01ffc9a7)` is a number and a shift.
contract Keys {
    mapping(bytes4 => bool) internal supported;
    mapping(bytes32 => uint256) internal settings;
    uint256 public total;

    function supportsInterface() external view returns (bool) {
        return supported[0x01ffc9a7];
    }

    function register(bytes4 id) external {
        supported[id] = true;
    }

    function fee() external view returns (uint256) {
        return settings["fee"];
    }

    function set(bytes32 name, uint256 value) external {
        settings[name] = value;
    }
}
