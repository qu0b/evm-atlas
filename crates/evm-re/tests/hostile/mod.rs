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

/// Entries of 8 bytes in a jump table, all within the 4,096 bytes that its index can reach.
const ENTRIES: usize = 512;

/// A jump to `table + (calldata[0] & mask)`, where the table begins right behind the jump.
fn jump_into_table(at: usize, mask: usize) -> Vec<u8> {
    const LEN: usize = 12;
    let mut code = vec![0x5b, 0x5f, 0x35]; // JUMPDEST; PUSH0; CALLDATALOAD
    code.extend([&push2(mask)[..], &[0x16], &push2(at + LEN), &[0x01, 0x56]].concat());
    assert_eq!(code.len(), LEN);
    code
}

/// `prefix`, a stack of 100 words, and a jump table. Each of its entries leaves an address of its own on
/// the stack and goes on to a second table, or to the same one again.
///
/// So one jump leads to hundreds of blocks, each time with a stack that none of them has seen. An engine
/// that follows tables has to count each of these states when it is made, not when its turn comes.
pub fn tables_behind_a_table(prefix: &[u8], goes_back: bool) -> Vec<u8> {
    let mut code = prefix.to_vec();
    code.extend([0x5b, 0x34]); // JUMPDEST; CALLVALUE
    code.extend([0x80; 99]); // DUP1
    let first = code.len();
    code.extend(jump_into_table(first, 0xfff));
    let entries = code.len();
    let second = entries + ENTRIES * 8;
    for i in 0..ENTRIES {
        let next = if goes_back { first } else { second };
        // JUMPDEST; its address; next; JUMP
        code.extend([&[0x5b][..], &push2(entries + i * 8), &push2(next), &[0x56]].concat());
    }
    code.extend(jump_into_table(second, 0xfff));
    code.extend([0x5b, 0x00].repeat(2_048)); // JUMPDEST; STOP
    code
}

/// The same with a table that the selector chooses from, as compilers do it, and that goes back to itself.
#[allow(dead_code, reason = "only the test for memory needs it")]
pub fn dispatcher_behind_itself() -> Vec<u8> {
    const LEN: usize = 18;
    let mut code = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x34];
    code.extend([0x80; 99]);
    let start = code.len();
    // JUMPDEST; selector = calldata[0] >> 224; (selector & 1023) * 8 + table; JUMP
    code.extend([0x5b, 0x5f, 0x35, 0x60, 0xe0, 0x1c]);
    code.extend([&push2(1_023)[..], &[0x16, 0x60, 8, 0x02]].concat());
    code.extend([&push2(start + LEN)[..], &[0x01, 0x56]].concat());
    assert_eq!(code.len(), start + LEN);
    for i in 0..1_024 {
        // JUMPDEST; i; start; JUMP
        code.extend([&[0x5b][..], &push2(i), &push2(start), &[0x56]].concat());
    }
    code
}
