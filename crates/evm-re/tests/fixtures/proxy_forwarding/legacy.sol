// SPDX-License-Identifier: MIT OR Apache-2.0
// Forwarders and look-alikes for solc 0.4 and 0.5. Compiled runtimes are in matrix.txt.
pragma solidity >=0.4.22 <0.6.0;

contract StateVariableProxy {
    address public admin;
    address public implementation;

    function () external payable {
        address target = implementation;
        assembly {
            let ptr := mload(0x40)
            calldatacopy(ptr, 0, calldatasize)
            let ok := delegatecall(gas, target, ptr, calldatasize, 0, 0)
            returndatacopy(ptr, 0, returndatasize)
            switch ok
            case 0 { revert(ptr, returndatasize) }
            default { return(ptr, returndatasize) }
        }
    }
}

contract NamedSlotProxy {
    function () external payable {
        bytes32 slot = keccak256("org.example.a-name-longer-than-one-word.implementation");
        assembly {
            calldatacopy(0, 0, calldatasize)
            let ok := delegatecall(gas, sload(slot), 0, calldatasize, 0, 0)
            if iszero(ok) { revert(0, 0) }
        }
    }
}

contract SelectorTableProxy {
    mapping(bytes4 => address) internal facets;

    function () external payable {
        address facet = facets[msg.sig];
        assembly {
            calldatacopy(0, 0, calldatasize)
            let ok := delegatecall(gas, facet, 0, calldatasize, 0, 0)
            if iszero(ok) { revert(0, 0) }
        }
    }
}

contract MemoryCopyProxy {
    address internal target;

    function forward(address to, bytes memory data) internal {
        assembly {
            let ok := delegatecall(gas, to, add(data, 0x20), mload(data), 0, 0)
            if iszero(ok) { revert(0, 0) }
        }
    }

    function () external payable {
        forward(target, msg.data);
    }
}

contract ProxyFactory {
    event Created(address proxy);

    function create() external {
        emit Created(address(new StateVariableProxy()));
    }
}
