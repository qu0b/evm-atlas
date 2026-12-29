// SPDX-License-Identifier: MIT
pragma solidity >=0.8.4;
/// Like Ext, but every call is either handed over, or answered with one word, or it fails.
contract Ext2 {
    address internal ext; uint256 internal total;
    error Unknown(bytes4 s);
    function plain() external view returns (uint256) { return total; }
    fallback(bytes calldata data) external payable returns (bytes memory) {
        bytes4 s = msg.sig;
        if (s == 0x11223344 || s == 0x22334455 || s == 0x33445566 || s == 0x44556677) {
            (bool ok, bytes memory r) = ext.delegatecall(data);
            if (!ok) assembly { revert(add(r, 32), mload(r)) }
            return r;
        }
        if (s == 0x55667788) assembly { mstore(0, 0x55667788) return(0x1c, 0x20) }
        revert Unknown(s);
    }
}
