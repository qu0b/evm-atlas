//! What the tests that limit the time and the memory of an analysis have in common.

/// Largest code of a deployed contract with EIP-7954, which comes with Amsterdam. Before, it is 24,576 bytes (EIP-170).
pub const MAX_CODE_LEN: usize = 65_536;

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

/// A mapping whose slot is one of 64, and whose values are structs with mappings to structs with mappings to structs.
///
/// Code that is shared like this declares the same type for each of the slots, with a thousand structs in it. What
/// an engine finds once it may only build, name, and print a bounded number of times.
///
/// The slots are addresses of `JUMPDEST`s, because a pass may keep more of these apart than of other numbers. They
/// go through memory, because a state may have such addresses on the stack as a part of its name.
pub fn one_type_behind_many_slots() -> Vec<u8> {
    const SLOTS: usize = 64;
    const OUTER: usize = 64;
    const INNER: usize = 16;
    // The free memory pointer of solc; mstore(0, caller)
    let mut code = vec![0x60, 0x80, 0x60, 0x40, 0x52, 0x33, 0x5f, 0x52];
    // JUMPDEST; mstore(32, its address); sload(keccak256(0, 64)); if callvalue: go to the end
    const SLOT_LEN: usize = 18;
    let end = code.len() + SLOTS * SLOT_LEN;
    for _ in 0..SLOTS {
        let slot = push2(code.len());
        code.extend([&[0x5b][..], &slot, &[0x60, 0x20, 0x52]].concat());
        code.extend([0x60, 0x40, 0x5f, 0x20, 0x54, 0x50]);
        code.extend([&[0x34][..], &push2(end), &[0x57]].concat());
    }
    assert_eq!(code.len(), end);
    // JUMPDEST; element = keccak256(0, 64)
    code.extend([0x5b, 0x60, 0x40, 0x5f, 0x20]);
    // DUP1; PUSH1 word; ADD; mstore(32, that); keccak256(0, 64): the value for the caller of the mapping in `word`
    let value = |word: usize| {
        let slot = [0x80, 0x60, word as u8, 0x01, 0x60, 0x20, 0x52];
        [&slot[..], &[0x60, 0x40, 0x5f, 0x20]].concat()
    };
    for outer in 0..OUTER {
        code.extend(value(outer));
        for inner in 0..INNER {
            // Its second word is read, so it is a struct: PUSH1 1; ADD; SLOAD; POP
            code.extend([&value(inner)[..], &[0x60, 0x01, 0x01, 0x54, 0x50]].concat());
        }
        code.push(0x50);
    }
    code.push(0x00);
    code
}
