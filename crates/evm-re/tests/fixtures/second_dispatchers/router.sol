// SPDX-License-Identifier: MIT
pragma solidity >=0.7.6;

/// Hands every call that is not its own to one of four modules. One function makes all comparisons.
contract Router {
    address constant MODULE_0 = 0x1111111111111111111111111111111111111111;
    address constant MODULE_1 = 0x2222222222222222222222222222222222222222;
    address constant MODULE_2 = 0x3333333333333333333333333333333333333333;
    address constant MODULE_3 = 0x4444444444444444444444444444444444444444;

    uint256 public calls;

    function isSame(bytes4 sig, bytes4 other) internal pure returns (bool) {
        if (sig == other) return true;
        return false;
    }

    function moduleOf(bytes4 sig) internal pure returns (address) {
        if (
            isSame(sig, 0x45b8cfae) || isSame(sig, 0x52795307) || isSame(sig, 0x72a9701b)
                || isSame(sig, 0x16a3f5be) || isSame(sig, 0x41ef7910) || isSame(sig, 0x48755cee)
                || isSame(sig, 0x754615c9) || isSame(sig, 0xca9468ff) || isSame(sig, 0xa00bd913)
                || isSame(sig, 0x115d02db)
        ) return MODULE_0;
        if (
            isSame(sig, 0xb553dacf) || isSame(sig, 0xdc864476) || isSame(sig, 0x51331af7)
                || isSame(sig, 0xbd3cd5b7) || isSame(sig, 0x6b28e016) || isSame(sig, 0xc5dc45d5)
                || isSame(sig, 0x3da4f065) || isSame(sig, 0xe08f85f7) || isSame(sig, 0x16f0947b)
                || isSame(sig, 0x5b43e403)
        ) return MODULE_1;
        if (
            isSame(sig, 0xbcbf5709) || isSame(sig, 0xf1fd69a1) || isSame(sig, 0xe8f0fec1)
                || isSame(sig, 0x22def708) || isSame(sig, 0x6dc14644) || isSame(sig, 0x1234b3d8)
                || isSame(sig, 0x2ba3500e) || isSame(sig, 0x7c818668) || isSame(sig, 0x690b969b)
                || isSame(sig, 0x7c13ceae)
        ) return MODULE_2;
        if (
            isSame(sig, 0xda408466) || isSame(sig, 0xd0954361) || isSame(sig, 0x28dc13e4)
                || isSame(sig, 0xee0836d2) || isSame(sig, 0x744154ac) || isSame(sig, 0x936bf80c)
                || isSame(sig, 0xa49a68ae) || isSame(sig, 0x5cbf8791) || isSame(sig, 0x545ba93d)
                || isSame(sig, 0xc75a18d2)
        ) return MODULE_3;
        revert("no such function");
    }

    fallback(bytes calldata) external payable returns (bytes memory) {
        (bool ok, bytes memory answer) = moduleOf(msg.sig).delegatecall(msg.data);
        require(ok, "failed");
        return answer;
    }
}
