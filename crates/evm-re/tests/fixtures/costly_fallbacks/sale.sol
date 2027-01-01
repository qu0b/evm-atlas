// SPDX-License-Identifier: MIT
pragma solidity >=0.4.21;

/// A sale with many functions, whose fallback has 4,096 ways through it. Before solc 0.6, `fallback()` is `function ()`.
contract Sale {
    mapping(uint256 => uint256) internal limits;
    uint256 internal raised;

    fallback() external payable {
        uint256 bonus = 0;
        if (block.timestamp < limits[0]) bonus += 1;
        if (block.timestamp < limits[1]) bonus += 2;
        if (block.timestamp < limits[2]) bonus += 4;
        if (block.timestamp < limits[3]) bonus += 8;
        if (block.timestamp < limits[4]) bonus += 16;
        if (block.timestamp < limits[5]) bonus += 32;
        if (block.timestamp < limits[6]) bonus += 64;
        if (block.timestamp < limits[7]) bonus += 128;
        if (block.timestamp < limits[8]) bonus += 256;
        if (block.timestamp < limits[9]) bonus += 512;
        if (block.timestamp < limits[10]) bonus += 1024;
        if (block.timestamp < limits[11]) bonus += 2048;
        raised += msg.value * (100 + bonus);
    }

    function set(uint256 i, uint256 x) external { limits[i] = x; }
    function buy() external payable { raised += msg.value; }
    function twice(uint256 x) external pure returns (uint256) { return 2 * x; }
    function view00() external view returns (uint256) { return limits[100]; }
    function view01() external view returns (uint256) { return limits[101]; }
    function view02() external view returns (uint256) { return limits[102]; }
    function view03() external view returns (uint256) { return limits[103]; }
    function view04() external view returns (uint256) { return limits[104]; }
    function view05() external view returns (uint256) { return limits[105]; }
    function view06() external view returns (uint256) { return limits[106]; }
    function view07() external view returns (uint256) { return limits[107]; }
    function view08() external view returns (uint256) { return limits[108]; }
    function view09() external view returns (uint256) { return limits[109]; }
    function view10() external view returns (uint256) { return limits[110]; }
    function view11() external view returns (uint256) { return limits[111]; }
    function view12() external view returns (uint256) { return limits[112]; }
    function view13() external view returns (uint256) { return limits[113]; }
    function view14() external view returns (uint256) { return limits[114]; }
    function view15() external view returns (uint256) { return limits[115]; }
    function view16() external view returns (uint256) { return limits[116]; }
    function view17() external view returns (uint256) { return limits[117]; }
    function view18() external view returns (uint256) { return limits[118]; }
    function view19() external view returns (uint256) { return limits[119]; }
    function view20() external view returns (uint256) { return limits[120]; }
    function view21() external view returns (uint256) { return limits[121]; }
    function view22() external view returns (uint256) { return limits[122]; }
    function view23() external view returns (uint256) { return limits[123]; }
    function view24() external view returns (uint256) { return limits[124]; }
    function view25() external view returns (uint256) { return limits[125]; }
    function view26() external view returns (uint256) { return limits[126]; }
    function view27() external view returns (uint256) { return limits[127]; }
    function view28() external view returns (uint256) { return limits[128]; }
    function view29() external view returns (uint256) { return limits[129]; }
    function view30() external view returns (uint256) { return limits[130]; }
    function view31() external view returns (uint256) { return limits[131]; }
    function view32() external view returns (uint256) { return limits[132]; }
    function view33() external view returns (uint256) { return limits[133]; }
    function view34() external view returns (uint256) { return limits[134]; }
    function view35() external view returns (uint256) { return limits[135]; }
    function view36() external view returns (uint256) { return limits[136]; }
    function view37() external view returns (uint256) { return limits[137]; }
    function view38() external view returns (uint256) { return limits[138]; }
    function view39() external view returns (uint256) { return limits[139]; }
    function view40() external view returns (uint256) { return limits[140]; }
    function view41() external view returns (uint256) { return limits[141]; }
    function view42() external view returns (uint256) { return limits[142]; }
    function view43() external view returns (uint256) { return limits[143]; }
}
