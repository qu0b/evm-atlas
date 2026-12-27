// SPDX-License-Identifier: MIT OR Apache-2.0
// Targets fixed at deployment (solc 0.8). Runtimes in matrix.txt are what the constructor returns.
pragma solidity ^0.8.0;

interface IBeacon {
    function implementation() external view returns (address);
}

contract ImmutableTargetProxy {
    address internal immutable target = address(0x1111111111222222222233333333334444444444);

    fallback() external payable {
        (bool ok, ) = target.delegatecall(msg.data);
        require(ok);
    }
}

contract ImmutableBeaconProxy {
    IBeacon internal immutable beacon = IBeacon(address(0x5555555555666666666677777777778888888888));

    fallback() external payable {
        (bool ok, ) = beacon.implementation().delegatecall(msg.data);
        require(ok);
    }
}
