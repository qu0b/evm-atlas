use super::types::EventTopic;
use crate::disasm::Instruction;
use std::collections::BTreeSet;

/// Extract static 32-byte event topic0 constants feeding `LOG1`..`LOG4`.
pub(super) fn extract_event_topics(insns: &[Instruction]) -> Vec<EventTopic> {
    let mut seen = BTreeSet::new();
    let mut events = Vec::new();

    for (idx, insn) in insns.iter().enumerate() {
        let byte = insn.opcode.byte;
        if !(0xa1..=0xa4).contains(&byte) {
            continue;
        }
        let log_arity = byte - 0xa0;
        // Scan backward within a small local window for PUSH32 topic0 constants.
        // In Solidity, topic0 is typically pushed within ~20 instructions before LOGn.
        let window_start = idx.saturating_sub(24);
        for prev in insns[window_start..idx].iter().rev() {
            // Stop at basic-block boundary
            if prev.opcode.is_terminator || prev.opcode.byte == 0x5b {
                break;
            }
            if prev.opcode.byte == 0x7f && prev.immediate.len() == 32 {
                // Skip obvious bitmasks (e.g. 0x0000...ffff or 0xffff...0000) and EIP-1967 slots
                if is_likely_bitmask(&prev.immediate) {
                    continue;
                }
                let topic0 = format!("0x{}", hex::encode(&prev.immediate));
                if seen.insert(topic0.clone()) {
                    events.push(EventTopic {
                        topic0,
                        log_arity,
                        pc: insn.pc,
                    });
                }
                break;
            }
        }
    }

    events
}

fn is_likely_bitmask(bytes: &[u8]) -> bool {
    let zeros = bytes.iter().filter(|&&b| b == 0x00).count();
    let ffs = bytes.iter().filter(|&&b| b == 0xff).count();
    zeros + ffs >= 28
}
