// SPDX-License-Identifier: MIT
pragma solidity >=0.4.16;

// Structs in memory begin as zeros, one store per word. Four of these are more known words than the
// analysis keeps, and the slots of the mappings are written to memory behind them.
contract LargeStructs {
    struct Large {
        uint w0; uint w1; uint w2; uint w3; uint w4; uint w5; uint w6; uint w7; uint w8; uint w9;
        uint w10; uint w11; uint w12; uint w13; uint w14; uint w15; uint w16; uint w17; uint w18; uint w19;
        uint w20; uint w21; uint w22; uint w23; uint w24; uint w25; uint w26; uint w27; uint w28; uint w29;
        uint w30; uint w31; uint w32; uint w33; uint w34; uint w35; uint w36; uint w37; uint w38; uint w39;
    }

    uint internal first;
    mapping(uint => uint) internal amounts;
    uint internal second;
    mapping(uint => mapping(uint => uint)) internal nested;
    uint[] internal items;

    function sum(uint key, uint at) external returns (uint) {
        Large memory a;
        Large memory b;
        Large memory c;
        Large memory d;
        // Nothing that is unknown was written to memory before, which would make room for one more word.
        uint amount = amounts[key];
        uint other = nested[key][at];
        nested[at][key] = amount;
        a.w1 = items[at];
        items.push(key);
        return amount + other + a.w1 + b.w2 + c.w3 + d.w4;
    }
}
