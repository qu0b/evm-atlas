// SPDX-License-Identifier: MIT
pragma solidity >=0.5.17;

/// Calls whose answer is optional: some tokens return a flag, and some return nothing.
contract Optional {
    address token;
    uint256 count;
    mapping(address => uint256) paid;
    event Paid(address indexed to, uint256 amount);

    /// OpenZeppelin's SafeERC20 with a check for code in front, as up to 4.8.
    function ask(bytes memory data) private {
        address to = token;
        uint256 size; assembly { size := extcodesize(to) }
        require(size > 0, "call to non-contract");
        (bool ok, bytes memory found) = to.call(data);
        if (!ok) {
            if (found.length > 0) { assembly { revert(add(32, found), mload(found)) } }
            revert("call failed");
        }
        if (found.length > 0) { require(abi.decode(found, (bool)), "not done"); }
    }
    /// As since 4.9: only an answer without data needs a look at the code.
    function askLater(bytes memory data) private {
        address to = token;
        (bool ok, bytes memory found) = to.call(data);
        if (!ok) {
            if (found.length > 0) { assembly { revert(add(32, found), mload(found)) } }
            revert("call failed");
        }
        if (found.length == 0) { uint256 size; assembly { size := extcodesize(to) } require(size > 0, "no contract"); }
        require(found.length == 0 || abi.decode(found, (bool)), "not done");
    }
    /// Uniswap's TransferHelper.
    function askShort(bytes memory data) private {
        (bool ok, bytes memory found) = token.call(data);
        require(ok && (found.length == 0 || abi.decode(found, (bool))), "TRANSFER_FAILED");
    }
    function pay(address to, uint256 a) external { ask(abi.encodeWithSignature("transfer(address,uint256)", to, a)); }
    function payLater(address to, uint256 a) external { askLater(abi.encodeWithSignature("transfer(address,uint256)", to, a)); }
    function payShort(address to, uint256 a) external { askShort(abi.encodeWithSignature("transfer(address,uint256)", to, a)); }
    function payAndCount(address to, uint256 a) external {
        paid[to] = a; ask(abi.encodeWithSignature("transfer(address,uint256)", to, a)); count = a; emit Paid(to, a);
    }
    function payTwice(address to, uint256 a) external {
        askShort(abi.encodeWithSignature("transfer(address,uint256)", to, a)); askShort(abi.encodeWithSignature("burn(uint256)", a)); count += a;
    }
    /// The answer itself is a result.
    function tryPay(address to, uint256 a) external returns (bool) {
        (bool ok, bytes memory found) = token.call(abi.encodeWithSignature("transfer(address,uint256)", to, a));
        return ok && (found.length == 0 || abi.decode(found, (bool)));
    }

    // These use the answer in another way, and a body must not say one of the above.
    function size(address to) external returns (uint256) { (bool ok, bytes memory found) = to.call(""); require(ok); return found.length; }
    function second(address to) external { (bool ok, bytes memory found) = to.call(""); require(ok && found.length >= 64); (, count) = abi.decode(found, (uint256, uint256)); }
    function exact(address to) external { (bool ok, bytes memory found) = to.call(""); require(ok && found.length != 20); count = 1; }
    function limit(address to) external { (bool ok, bytes memory found) = to.call(""); require(ok && found.length != 4096); count = 2; }
    function atLeast(address to) external { (bool ok, bytes memory found) = to.call(""); require(ok && found.length >= 33); count = 3; }
    function keep(address to) external { (bool ok, bytes memory found) = to.call(""); require(ok); count = found.length + 1; }
    function passOn(address to) external returns (bytes memory) { (bool ok, bytes memory found) = to.call(""); require(ok); return found; }
    function hashIt(address to) external { (bool ok, bytes memory found) = to.call(""); require(ok); count = uint256(keccak256(found)); }
}
