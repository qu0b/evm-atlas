// SPDX-License-Identifier: MIT
pragma solidity >=0.8.4;
/// Selectors are compared in a fallback: some calls are handed to an extension, some are answered here.
contract Ext {
    address internal ext; address internal owner; uint256 internal total; mapping(address => uint256) internal m;
    error Unknown(bytes4 s);
    function plain() external view returns (uint256) { return total; }
    fallback(bytes calldata data) external payable returns (bytes memory) {
        bytes4 s = msg.sig;
        if (s == 0x11223344 || s == 0x22334455 || s == 0x33445566 || s == 0x44556677) {   // handed over: nobody knows what it answers
            (bool ok, bytes memory r) = ext.delegatecall(data);
            if (!ok) assembly { revert(add(r, 32), mload(r)) }
            return r;
        }
        if (s == 0x55667788) assembly { mstore(0, 0x55667788) return(0x1c, 0x20) }         // one word
        else if (s == 0x66778899) { (address a, uint256 v) = abi.decode(data[4:], (address, uint256)); put(a, v); } // no answer
        else if (s == 0x778899aa) return abi.encode(ext);
        else revert Unknown(s);
        return "";
    }
    function put(address a, uint256 v) internal { require(msg.sender == owner); m[a] += v; total += v; }
}
