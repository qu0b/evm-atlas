// SPDX-License-Identifier: MIT
pragma solidity >=0.5.0;

interface Asked {
    function number() external view returns (uint256);
    function person() external view returns (address);
    function flag(address who) external view returns (bool);
    function small() external view returns (uint8);
    function triple() external view returns (uint112, uint112, uint32);
    function wide() external view returns (uint256, uint256, uint256, uint256, uint256, uint256, uint256);
    function sum(uint256 a, uint256 b, uint256 c) external view returns (uint256);
    function check(uint256 a) external view;
}

contract Calls {
    Asked other;
    uint256 total;
    mapping(address => Asked) others;

    function number() external view returns (uint256) {
        return other.number();
    }

    function numberOf(address who) external view returns (uint256) {
        return Asked(who).number();
    }

    function listed(address who) external view returns (uint256) {
        return others[who].number();
    }

    function person() external view returns (address) {
        return other.person();
    }

    function flag(address who) external view returns (bool) {
        return other.flag(who);
    }

    function small() external view returns (uint8) {
        return other.small();
    }

    function mine() external view returns (bool) {
        return other.flag(msg.sender);
    }

    function second() external view returns (uint112) {
        (, uint112 b, ) = other.triple();
        return b;
    }

    function last() external view returns (uint256) {
        (, , , , , , uint256 g) = other.wide();
        return g;
    }

    function chained() external view returns (uint256) {
        return Asked(other.person()).number();
    }

    function sum(uint256 a, uint256 b) external view returns (uint256) {
        return other.sum(a, 7, b);
    }

    function required(address who) external view returns (uint256) {
        require(other.flag(who), "no");
        return total;
    }

    function either(address who) external view returns (uint256) {
        if (total > 5) return other.number();
        return Asked(who).number();
    }

    function twice() external view returns (bool) {
        return other.number() < 9 || other.number() > 90;
    }

    function checked(uint256 a) external view returns (uint256) {
        other.check(a);
        return total;
    }
}
