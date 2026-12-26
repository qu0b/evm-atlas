// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity >=0.6.0;

abstract contract Base { uint256 n; function ping() external { n++; } }
contract Neither is Base {}
contract OnlyReceive is Base { receive() external payable { n += msg.value; } }
contract EmptyReceive is Base { receive() external payable {} }
contract OnlyFallback is Base { fallback() external payable { n += 7; } }
contract Unpaid is Base { fallback() external { n += 7; } }
contract Both is Base { receive() external payable { n += msg.value; } fallback() external { n += 7; } }
contract Shared is Base {
    function add() internal { n += 7; }
    receive() external payable { add(); }
    fallback() external payable { add(); }
}
contract Refuses is Base { fallback() external payable { revert(); } }
contract RefusesLate is Base { fallback() external payable { n += 7; revert(); } }
contract RefusesBoth is Base {
    receive() external payable { n += msg.value; revert(); }
    fallback() external { n += 7; revert(); }
}
contract OnlyShortData is Base { fallback() external payable { require(msg.data.length < 4); n += 7; } }
contract ReceiveAndShortData is Base {
    receive() external payable { n += msg.value; }
    fallback() external payable { require(msg.data.length < 4); n += 7; }
}
contract TwoBytes is Base { fallback() external { require(msg.data.length == 2); n += 7; } }
contract OneToThreeBytes is Base {
    fallback() external payable { require(msg.data.length > 0 && msg.data.length < 4); n += 7; }
}
contract NoneOrTwoBytes is Base {
    fallback() external payable { require(msg.data.length < 4 && msg.data.length % 2 == 0); n += 7; }
}
contract OnlyWithoutData is Base { fallback() external payable { require(msg.data.length == 0); n += 7; } }
contract OnlyWithValue is Base { fallback() external payable { require(msg.value > 0); n += 1; } }
contract NoFunctions { uint256 n; receive() external payable { n += msg.value; } }
contract Proxy {
    address target;
    receive() external payable { target = msg.sender; }
    fallback() external payable {
        address to = target;
        assembly {
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), to, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch ok
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
}
