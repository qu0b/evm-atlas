// SPDX-License-Identifier: MIT
pragma solidity >=0.4.16 <0.8.0;

/// Assembly that reads the calldata again, next to the decoder of ABI coder v1.
contract NoteProbe {
    mapping(address => uint256) private wards;
    mapping(address => uint8) private can;
    uint256 private total;

    /// Contracts of MakerDAO log the first two words of the calldata like this, whatever their types are.
    modifier note() {
        _;
        assembly {
            log3(0, 0, calldataload(0), calldataload(4), calldataload(36))
        }
    }

    function rely(address usr) external note {
        wards[usr] = 1;
    }

    function hope(address usr, uint8 n) external note {
        can[usr] = n;
    }

    /// The same without the modifier.
    function deny(address usr) external {
        wards[usr] = 0;
    }

    /// The source cuts off a part of a number that it also uses as a whole.
    function mask(uint256 src, uint256 wad) external {
        wards[address(uint160(src))] = src;
        total = wad;
    }

    function move(uint256 src, uint256 wad) external note {
        wards[address(uint160(src))] = src;
        total = wad;
    }
}
