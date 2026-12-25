// SPDX-License-Identifier: MIT
// Repo-owned source for the `storage` compiler matrix (solc 0.5.17 to 0.8.28).
pragma solidity >=0.5.17;

// Every function ends like the others of its kind, so the optimizer keeps one copy of that end. Only the slot on
// the stack tells them apart there.
contract SharedTailProbe {
    uint256 private unused; // 0
    mapping(string => uint256) private a; // 1
    mapping(string => uint256) private b; // 2
    mapping(string => uint256) private c; // 3
    mapping(string => uint256) private d; // 4
    mapping(string => uint256) private e; // 5
    mapping(string => uint256) private f; // 6
    mapping(string => uint256)[3] private g; // 7
    mapping(bytes => uint256)[2][2] private h; // 10

    function setA(string memory key, uint256 value) public { a[key] = value; }
    function setB(string memory key, uint256 value) public { b[key] = value; }
    function setC(string memory key, uint256 value) public { c[key] = value; }
    function setD(string memory key, uint256 value) public { d[key] = value; }
    function setE(string memory key, uint256 value) public { e[key] = value; }
    function setF(string memory key, uint256 value) public { f[key] = value; }
    function setG(string memory key, uint256 i) public { g[i][key] = i; }
    function setH(bytes memory key, uint256 i, uint256 j) public { h[i][j][key] = i; }

    function getA(string memory key) public view returns (uint256) { return a[key]; }
    function getB(string memory key) public view returns (uint256) { return b[key]; }
    function getC(string memory key) public view returns (uint256) { return c[key]; }
    function getD(string memory key) public view returns (uint256) { return d[key]; }
    function getE(string memory key) public view returns (uint256) { return e[key]; }
}
