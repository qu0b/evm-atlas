// SPDX-License-Identifier: MIT
pragma solidity >=0.5.0;

/// Reads storage at places that are computed, and asks the chain about words.
contract Places {
    struct Pair {
        uint256 number;
        address person;
    }

    address[] people;
    uint256[] numbers;
    uint256[5] five;
    Pair[] pairs;
    mapping(address => uint256[]) lists;
    uint256 limit;
    mapping(uint256 => uint256) map;

    function personAt(uint256 i) external view returns (address) { return people[i]; }
    function numberAt(uint256 i) external view returns (uint256) { return numbers[i]; }
    function fiveAt(uint256 i) external view returns (uint256) { return five[i]; }
    function pairAt(uint256 i) external view returns (uint256, address) { return (pairs[i].number, pairs[i].person); }
    function listed(address who, uint256 i) external view returns (uint256) { return lists[who][i]; }
    function through(uint256 i) external view returns (uint256) { return map[numbers[i]]; }
    function first() external view returns (uint256) { return numbers[0]; }

    function anywhere(uint256 slot) external view returns (uint256 word) { assembly { word := sload(slot) } }
    function behind(uint256 slot, uint256 by) external view returns (uint256 word) { assembly { word := sload(add(slot, by)) } }
    function behindChecked(uint256 slot, uint256 by) external view returns (uint256 word) { slot = slot + by; assembly { word := sload(slot) } }

    function asserted(uint256 number) external view returns (uint256) { assert(number < limit); return number; }
    function neither(uint256 number) external view returns (uint256) {
        require(number != 7);
        if (number > limit) { assembly { invalid() } }
        return number;
    }

    function balanceOf(address who) external view returns (uint256) { return who.balance; }
    function balanceOfWord(uint256 who) external view returns (uint256 sum) { assembly { sum := balance(who) } }
    function mine() external view returns (uint256) { return address(this).balance; }
    function isRich(address who) external view returns (bool) { return who.balance >= limit; }
    function balanceOfPerson() external view returns (uint256) { return people[0].balance; }
    function codeOf(address who) external view returns (bytes32 hash) { assembly { hash := extcodehash(who) } }
    function blockAt(uint256 number) external view returns (bytes32) { return blockhash(number); }
    function origin() external view returns (address) { return tx.origin; }
    function price() external view returns (uint256) { return tx.gasprice; }
    function miner() external view returns (address) { return block.coinbase; }
    function gasLimit() external view returns (uint256) { return block.gaslimit; }
}
