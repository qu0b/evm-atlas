// SPDX-License-Identifier: MIT OR Apache-2.0
// Forwarders and look-alikes for solc 0.8. Compiled runtimes are in matrix.txt.
pragma solidity ^0.8.0;

interface IBeacon {
    function implementation() external view returns (address);
}

interface IRegistry {
    function getApp(bytes32 id) external view returns (address);
}

contract Eip1967Proxy {
    bytes32 internal constant SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    fallback() external payable {
        bytes32 slot = SLOT;
        assembly {
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), sload(slot), 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch ok
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }

    receive() external payable {}
}

contract BeaconProxy {
    fallback() external payable {
        address beacon;
        assembly {
            beacon := sload(0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50)
        }
        (bool ok, ) = IBeacon(beacon).implementation().delegatecall(msg.data);
        require(ok);
    }
}

contract StateVariableProxy {
    address public admin;
    address public implementation;

    function setImplementation(address next) external {
        require(msg.sender == admin, "admin only");
        implementation = next;
    }

    fallback() external payable {
        (bool ok, ) = implementation.delegatecall(msg.data);
        require(ok, "call failed");
    }
}

contract PackedProxy {
    bool public paused;
    address public implementation;

    fallback() external payable {
        require(!paused);
        (bool ok, ) = implementation.delegatecall(msg.data);
        require(ok);
    }
}

contract NamedSlotProxy {
    fallback() external payable {
        bytes32 slot = keccak256("org.example.a-name-longer-than-one-word.implementation");
        address target;
        assembly {
            target := sload(slot)
        }
        (bool ok, ) = target.delegatecall(msg.data);
        require(ok);
    }
}

contract SelectorTableProxy {
    mapping(bytes4 => address) internal facets;

    fallback() external payable {
        address facet = facets[msg.sig];
        assembly {
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), facet, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            if iszero(ok) { revert(0, returndatasize()) }
            return(0, returndatasize())
        }
    }
}

contract RegistryProxy {
    IRegistry internal registry;

    fallback() external payable {
        (bool ok, ) = registry.getApp("app").delegatecall(msg.data);
        require(ok);
    }
}

contract AppendingProxy {
    address internal target;

    fallback() external payable {
        (bool ok, ) = target.delegatecall(abi.encodePacked(msg.data, msg.sender));
        require(ok);
    }
}

contract ProxyFactory {
    event Created(address proxy);

    function create() external {
        emit Created(address(new Eip1967Proxy()));
    }
}

contract Multicall {
    uint256 public total;

    function add(uint256 value) external {
        total += value;
    }

    function multicall(bytes[] calldata calls) external {
        for (uint256 i = 0; i < calls.length; i++) {
            (bool ok, ) = address(this).delegatecall(calls[i]);
            require(ok);
        }
    }
}

contract UupsImplementation {
    function upgradeToAndCall(address next, bytes calldata data) external payable {
        assembly {
            sstore(0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc, next)
        }
        (bool ok, ) = next.delegatecall(data);
        require(ok);
    }
}

contract ReencodingFallback {
    address internal handler;

    fallback() external payable {
        (bool ok, ) = handler.delegatecall(abi.encodeWithSignature("handle(bytes)", msg.data));
        require(ok);
    }
}

contract CallingFallback {
    address internal handler;
    address internal module;

    function run(bytes calldata data) external {
        (bool ok, ) = module.delegatecall(data);
        require(ok);
    }

    fallback() external payable {
        (bool ok, ) = handler.call(msg.data);
        require(ok);
    }
}

contract SelfForwarder {
    fallback() external payable {
        (bool ok, ) = address(this).delegatecall(msg.data);
        require(ok);
    }
}

interface IToken {
    function balanceOf(address owner) external view returns (uint256);

    function pull() external;
}

// Both balances are read by the same instructions, but they differ.
contract TwoReadingsProxy {
    address internal target;
    IToken internal token;

    function balance() internal view returns (uint256) {
        return token.balanceOf(address(this));
    }

    fallback() external payable {
        uint256 before = balance();
        token.pull();
        unchecked {
            require(balance() - before != 0);
        }
        (bool ok, ) = target.delegatecall(msg.data);
        require(ok);
    }
}

// The size of the calldata does not change, so this never gets to the call.
contract SameReadingTwice {
    address internal target;

    function size() internal pure returns (uint256) {
        return msg.data.length;
    }

    fallback() external payable {
        uint256 before = size();
        unchecked {
            require(size() - before != 0);
        }
        (bool ok, ) = target.delegatecall(msg.data);
        require(ok);
    }
}
