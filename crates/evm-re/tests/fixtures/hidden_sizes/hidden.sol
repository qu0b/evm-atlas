// SPDX-License-Identifier: MIT
pragma solidity ^0.8.4;

/// Functions that do something else at sizes which are easy to miss, and twins that do not.
contract Hidden {
    uint256 public done;
    address public owner;
    string private _uri;

    /// Two comparisons without a jump between them: no length alone makes both true.
    function three(bytes calldata a, bytes calldata b, bytes calldata c) external {
        bool ok;
        assembly { ok := and(eq(a.length, b.length), eq(b.length, c.length)) }
        require(ok, "length");
        done = 1;
    }
    function both(bytes calldata a, bytes calldata b) external returns (uint256) {
        bool ok;
        assembly { ok := and(eq(a.length, 65), eq(b.length, 20)) }
        if (ok) owner = msg.sender;
        return 7;
    }
    /// The product is the length modulo 64.
    function wrapped(bytes calldata a) external returns (uint256) {
        unchecked { if (a.length * (3 << 250) == 60 << 250) owner = msg.sender; }
        return 9;
    }
    /// The size of all calldata, without any argument that has a length.
    function sized(uint256 a) external returns (uint256) {
        if (msg.data.length == 101) owner = msg.sender;
        return a;
    }
    function limited(uint256 a) external pure returns (uint256) {
        require(msg.data.length <= 5000, "too long");
        return a;
    }
    /// Texts in storage that are longer than usual.
    function uri() external view returns (string memory) {
        require(bytes(_uri).length < 100, "too long");
        return _uri;
    }
    function cut() external view returns (string memory) {
        bytes memory b = bytes(_uri);
        if (b.length <= 96) return _uri;
        assembly { mstore(b, 96) }
        return string(b);
    }
    /// Answers of other contracts: two of different sizes, and one with more behind its word.
    function answers(address a, address b) external returns (uint256) {
        (bool x, bytes memory p) = a.call("");
        (bool y, bytes memory q) = b.call("");
        require(x && y, "failed");
        if (p.length != q.length) owner = msg.sender;
        return 1;
    }
    function more(address a) external returns (uint256 r) {
        r = Hidden(a).done();
        uint256 size;
        assembly { size := returndatasize() }
        if (size == 101) owner = msg.sender;
    }

    function threeTwin(bytes calldata, bytes calldata, bytes calldata) external { done = 1; }
    function sizedTwin(uint256 a) external returns (uint256) { owner = msg.sender; return a; }
    function uriTwin() external view returns (string memory) { return _uri; }
    function answersTwin(address a, address b) external returns (uint256) {
        (bool x, ) = a.call("");
        (bool y, ) = b.call("");
        require(x && y, "failed");
        return 1;
    }
    function moreTwin(address a) external view returns (uint256) { return Hidden(a).done(); }
}
