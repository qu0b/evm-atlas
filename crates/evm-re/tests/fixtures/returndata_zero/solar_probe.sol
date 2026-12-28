// SPDX-License-Identifier: MIT
pragma solidity >=0.8.0 <0.9.0;

interface Hook {
    function moved(address from, uint256 amount) external returns (bool);
}

/// Storage and errors at addresses that a compiler may write as `RETURNDATASIZE`. There are enough functions
/// for a table of jumps.
contract SolarProbe {
    error Unauthorized(address caller);
    error Paused();
    error HookFailed();

    uint256 total;
    mapping(address => uint256) balances;
    mapping(address => mapping(address => uint256)) allowances;
    address owner;
    uint256[4] ring;
    mapping(uint256 => bool) seen;
    bool paused;
    Hook hook;
    mapping(address => uint256) calls;

    function totalSupply() external view returns (uint256) { return total; }
    function balanceOf(address who) external view returns (uint256) { return balances[who]; }
    function allowance(address a, address b) external view returns (uint256) { return allowances[a][b]; }
    function approve(address b, uint256 n) external { allowances[msg.sender][b] = n; }
    function mint(address to, uint256 n) external {
        if (msg.sender != owner) revert Unauthorized(msg.sender);
        total += n;
        balances[to] += n;
    }
    function push(uint256 i, uint256 value) external { ring[i % 4] = value; }
    function mark(uint256 id) external { seen[id] = true; }
    function wasSeen(uint256 id) external view returns (bool) { return seen[id]; }
    function pause(bool on) external { paused = on; }
    function setHook(Hook h) external { hook = h; }
    function move(address to, uint256 n) external {
        if (paused) revert Paused();
        balances[msg.sender] -= n;
        balances[to] += n;
        // Behind this call `RETURNDATASIZE` is no zero.
        if (!hook.moved(msg.sender, n)) revert HookFailed();
        calls[msg.sender] += 1;
    }
}
