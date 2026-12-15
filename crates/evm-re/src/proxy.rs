use crate::disasm::Instruction;
use serde::{Deserialize, Serialize};

// Standard proxy storage slots (hex without 0x)
const EIP1967_IMPL_SLOT: &str = "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
const EIP1967_BEACON_SLOT: &str =
    "a3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50";
const EIP1967_ADMIN_SLOT: &str = "b53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";
const EIP1822_PROXIABLE_SLOT: &str =
    "c5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7";
// Pre-EIP-1967 ZeppelinOS / OpenZeppelin legacy proxy slots (e.g. USDC FiatTokenProxy)
const ZEPPELINOS_IMPL_SLOT: &str =
    "7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3";
const ZEPPELINOS_ADMIN_SLOT: &str =
    "10d6a54a4754c8869d6886b5f5d7fbfa5b4522237ea5c60d11bc4e7a1ff9390b";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyKind {
    None,
    Eip1167MinimalProxy,
    Eip7702Delegation,
    Eip1967TransparentOrUups,
    Eip1967BeaconProxy,
    Eip1822Uups,
    ZeppelinOsLegacyProxy,
    Eip2535Diamond,
    CustomDelegatecallProxy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyInfo {
    pub kind: ProxyKind,
    /// Statically embedded implementation address (for EIP-1167 / EIP-7702).
    pub static_target: Option<String>,
    /// Relevant EIP storage slots to query on-chain via `eth_getStorageAt`.
    pub slots_to_probe: Vec<String>,
    /// True if bytecode contains at least one DELEGATECALL instruction.
    pub has_delegatecall: bool,
}

/// Detect proxy / clone / delegation patterns from raw runtime bytecode and decoded instructions.
pub fn detect_proxy(raw_bytecode: &[u8], insns: &[Instruction]) -> ProxyInfo {
    // 1. EIP-7702 EOA delegation designator: exactly 23 bytes `0xef0100 || 20-byte address`
    if raw_bytecode.len() == 23 && raw_bytecode[0..3] == [0xef, 0x01, 0x00] {
        return ProxyInfo {
            kind: ProxyKind::Eip7702Delegation,
            static_target: Some(format!("0x{}", hex::encode(&raw_bytecode[3..23]))),
            slots_to_probe: Vec::new(),
            has_delegatecall: false,
        };
    }

    // 2. Standard EIP-1167 minimal proxy clone (45 bytes):
    // 363d3d373d3d3d363d73 <20-byte-addr> 5af43d82803e903d91602b57fd5bf3
    if raw_bytecode.len() == 45
        && raw_bytecode[0..10] == [0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73]
        && raw_bytecode[30..45]
            == [
                0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b,
                0xf3,
            ]
    {
        return ProxyInfo {
            kind: ProxyKind::Eip1167MinimalProxy,
            static_target: Some(format!("0x{}", hex::encode(&raw_bytecode[10..30]))),
            slots_to_probe: Vec::new(),
            has_delegatecall: true,
        };
    }

    // Relaxed EIP-1167 variant (leading-zero addresses using PUSH16..PUSH19, e.g. vanity targets)
    if (35..=46).contains(&raw_bytecode.len())
        && raw_bytecode.starts_with(&[0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d])
        && raw_bytecode.ends_with(&[0xfd, 0x5b, 0xf3])
        && raw_bytecode.len() > 10
        && (0x60..=0x73).contains(&raw_bytecode[9])
    {
        let push_len = (raw_bytecode[9] - 0x5f) as usize;
        if 10 + push_len < raw_bytecode.len() {
            let mut addr = [0u8; 20];
            addr[20 - push_len..].copy_from_slice(&raw_bytecode[10..10 + push_len]);
            return ProxyInfo {
                kind: ProxyKind::Eip1167MinimalProxy,
                static_target: Some(format!("0x{}", hex::encode(addr))),
                slots_to_probe: Vec::new(),
                has_delegatecall: true,
            };
        }
    }

    let mut has_delegatecall = false;
    let mut has_1967_impl = false;
    let mut has_1967_beacon = false;
    let mut has_1967_admin = false;
    let mut has_1822 = false;
    let mut has_zos_impl = false;
    let mut has_zos_admin = false;
    let mut has_diamond_facets_sel = false;
    let mut has_delegatecall_forwarding_pattern = false;

    for (idx, insn) in insns.iter().enumerate() {
        if insn.opcode.byte == 0xf4 {
            has_delegatecall = true;
            // Detect classic proxy forwarding loop: CALLDATACOPY before DELEGATECALL + RETURNDATACOPY after
            let before = &insns[idx.saturating_sub(24)..idx];
            let after = &insns[(idx + 1)..(idx + 24).min(insns.len())];
            if before.iter().any(|i| i.opcode.byte == 0x37)
                && after.iter().any(|i| i.opcode.byte == 0x3e)
            {
                has_delegatecall_forwarding_pattern = true;
            }
        }
        if insn.opcode.byte == 0x63 && insn.immediate == [0x7a, 0x0e, 0xd6, 0x27] {
            // facets() selector
            has_diamond_facets_sel = true;
        }
        if insn.opcode.byte == 0x7f && insn.immediate.len() == 32 {
            let h = hex::encode(&insn.immediate);
            if h == EIP1967_IMPL_SLOT {
                has_1967_impl = true;
            } else if h == EIP1967_BEACON_SLOT {
                has_1967_beacon = true;
            } else if h == EIP1967_ADMIN_SLOT {
                has_1967_admin = true;
            } else if h == EIP1822_PROXIABLE_SLOT {
                has_1822 = true;
            } else if h == ZEPPELINOS_IMPL_SLOT {
                has_zos_impl = true;
            } else if h == ZEPPELINOS_ADMIN_SLOT {
                has_zos_admin = true;
            }
        }
    }

    let mut slots_to_probe = Vec::new();
    if has_1967_impl {
        slots_to_probe.push(format!("0x{EIP1967_IMPL_SLOT}"));
    }
    if has_1967_beacon {
        slots_to_probe.push(format!("0x{EIP1967_BEACON_SLOT}"));
    }
    if has_1967_admin {
        slots_to_probe.push(format!("0x{EIP1967_ADMIN_SLOT}"));
    }
    if has_1822 {
        slots_to_probe.push(format!("0x{EIP1822_PROXIABLE_SLOT}"));
    }
    if has_zos_impl {
        slots_to_probe.push(format!("0x{ZEPPELINOS_IMPL_SLOT}"));
    }
    if has_zos_admin {
        slots_to_probe.push(format!("0x{ZEPPELINOS_ADMIN_SLOT}"));
    }

    let kind = if has_delegatecall && has_1967_beacon && !has_1967_impl {
        ProxyKind::Eip1967BeaconProxy
    } else if has_delegatecall && has_1967_impl {
        ProxyKind::Eip1967TransparentOrUups
    } else if has_delegatecall && has_1822 {
        ProxyKind::Eip1822Uups
    } else if has_delegatecall && has_zos_impl {
        ProxyKind::ZeppelinOsLegacyProxy
    } else if has_delegatecall && has_diamond_facets_sel {
        ProxyKind::Eip2535Diamond
    } else if has_delegatecall
        && (has_delegatecall_forwarding_pattern || raw_bytecode.len() <= 2048)
    {
        ProxyKind::CustomDelegatecallProxy
    } else {
        ProxyKind::None
    };

    ProxyInfo {
        kind,
        static_target: None,
        slots_to_probe,
        has_delegatecall,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::disassemble;

    #[test]
    fn detects_eip1167_clone() {
        let raw = hex::decode(
            "363d3d373d3d3d363d73bebebebebebebebebebebebebebebebebebebebe5af43d82803e903d91602b57fd5bf3",
        )
        .unwrap();
        let insns = disassemble(&raw);
        let info = detect_proxy(&raw, &insns);
        assert_eq!(info.kind, ProxyKind::Eip1167MinimalProxy);
        assert_eq!(
            info.static_target.as_deref(),
            Some("0xbebebebebebebebebebebebebebebebebebebebe")
        );
    }

    #[test]
    fn detects_eip7702_delegation() {
        let raw = hex::decode("ef01001122334455667788990011223344556677889900").unwrap();
        let insns = disassemble(&raw);
        let info = detect_proxy(&raw, &insns);
        assert_eq!(info.kind, ProxyKind::Eip7702Delegation);
        assert_eq!(
            info.static_target.as_deref(),
            Some("0x1122334455667788990011223344556677889900")
        );
    }
}
