//! What the tests that limit the time and the memory of an analysis have in common.

/// Largest code of a deployed contract (EIP-170).
pub const MAX_CODE_LEN: usize = 24_576;

pub fn push2(value: usize) -> [u8; 3] {
    let [high, low] = u16::try_from(value).expect("fits PUSH2").to_be_bytes();
    [0x61, high, low]
}

/// Loops that leave one more address on a deep stack on every turn, which moves all others down by one.
///
/// Where a turn meets the one before it, no two words are equal. A pass that keeps the addresses that a
/// word can be gets a new set for each word on every turn.
pub fn shifting_stacks() -> Vec<u8> {
    const TARGETS: usize = 3_000;
    const DEPTH: usize = 990;
    let first_target = MAX_CODE_LEN - TARGETS;
    // The free memory pointer of solc, and `sload(0)`: some passes only look at such contracts.
    let mut code = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x5f, 0x54, 0x50];
    for i in 0..7 {
        // if calldata[i]: go to the next loop
        let next = code.len() + 7 + 3 * DEPTH + 8;
        code.extend([0x60, i as u8, 0x35]);
        code.extend(push2(next));
        code.push(0x57);
        for word in 0..DEPTH {
            code.extend(push2(first_target + (7 * word + 31 * i) % TARGETS));
        }
        // JUMPDEST; its address, twice; JUMP
        let here = push2(code.len());
        code.push(0x5b);
        code.extend([here, here].concat());
        code.push(0x56);
        assert_eq!(code.len(), next);
        code.push(0x5b);
    }
    code.resize(first_target, 0x00);
    code.resize(MAX_CODE_LEN, 0x5b);
    code
}
