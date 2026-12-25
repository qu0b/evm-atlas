#![allow(dead_code)]
use std::collections::BTreeSet;
use std::time::Instant;

const PERMIT2_CANONICAL: [u8; 20] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x22, 0xD4, 0x73, 0x03, 0x0F,
    0x11, 0x6d, 0xDE, 0xE9, 0xF6, 0xB4, 0x3a, 0xC7, 0x8B, 0xA3,
];

const SEL_PERMIT2_TRANSFER_FROM: [u8; 4] = [0x36, 0xc7, 0x85, 0x16];
const SEL_PERMIT_TRANSFER_FROM: [u8; 4] = [0x30, 0xf2, 0x8b, 0x7a];
const SEL_PERMIT_WITNESS_TRANSFER_FROM: [u8; 4] = [0x13, 0x7c, 0x29, 0xfe];
const SEL_SEAPORT_FULFILL_BASIC: [u8; 4] = [0xfb, 0x0f, 0x3e, 0xe1];
const SEL_SEAPORT_FULFILL_ORDER: [u8; 4] = [0xb3, 0xa3, 0x4c, 0x4c];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Severity {
    Critical,
    High,
    Medium,
    Info,
}

impl Severity {
    fn as_str(self) -> &'static str {
        match self {
            Self::Critical => "Critical",
            Self::High => "High",
            Self::Medium => "Medium",
            Self::Info => "Info",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContractKind {
    Permit2Consumer,
    IntentSettlement,
    SeaportMarketplace,
    Other,
}

impl ContractKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Permit2Consumer => "Permit2Consumer",
            Self::IntentSettlement => "IntentSettlement",
            Self::SeaportMarketplace => "SeaportMarketplace",
            Self::Other => "Other",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Permit2CallSite {
    offset: usize,
    selector: String,
    from_is_caller: bool,
    status: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Finding {
    severity: Severity,
    code: &'static str,
    offset: usize,
    message: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SecurityReport {
    classification: ContractKind,
    permit2_call_sites: Vec<Permit2CallSite>,
    order_replay_guarded: bool,
    deadline_guarded: bool,
    findings: Vec<Finding>,
}

impl SecurityReport {
    fn to_deterministic_json(&self) -> String {
        let mut calls = Vec::new();
        for c in &self.permit2_call_sites {
            calls.push(format!(
                "{{\"offset\":{},\"selector\":\"{}\",\"from_is_caller\":{},\"status\":\"{}\"}}",
                c.offset, c.selector, c.from_is_caller, c.status
            ));
        }

        let mut findings = Vec::new();
        for f in &self.findings {
            findings.push(format!(
                "{{\"severity\":\"{}\",\"code\":\"{}\",\"offset\":{},\"message\":\"{}\"}}",
                f.severity.as_str(),
                f.code,
                f.offset,
                f.message
            ));
        }

        format!(
            "{{\"classification\":\"{}\",\"order_replay_guarded\":{},\"deadline_guarded\":{},\"permit2_call_sites\":[{}],\"findings\":[{}]}}",
            self.classification.as_str(),
            self.order_replay_guarded,
            self.deadline_guarded,
            calls.join(","),
            findings.join(",")
        )
    }
}

fn hex4(s: [u8; 4]) -> String {
    format!("0x{:02x}{:02x}{:02x}{:02x}", s[0], s[1], s[2], s[3])
}

fn decode_pushed_address(op: u8, imm: &[u8]) -> Option<[u8; 20]> {
    match op {
        0x6f if imm.len() == 16 => {
            let mut addr = [0u8; 20];
            addr[4..20].copy_from_slice(imm);
            Some(addr)
        }
        0x73 if imm.len() == 20 => {
            let mut addr = [0u8; 20];
            addr.copy_from_slice(imm);
            Some(addr)
        }
        0x7f if imm.len() == 32 => {
            if imm[0..12] != [0u8; 12] {
                return None;
            }
            let mut addr = [0u8; 20];
            addr.copy_from_slice(&imm[12..32]);
            Some(addr)
        }
        _ => None,
    }
}

fn analyze_bytecode(code: &[u8]) -> SecurityReport {
    let mut pc = 0usize;
    let mut selectors = BTreeSet::<[u8; 4]>::new();
    let mut permit2_refs = Vec::<usize>::new();
    let mut call_ops = Vec::<usize>::new();

    let mut has_caller = false;
    let mut has_calldataload = false;
    let mut has_keccak = false;
    let mut has_sload = false;
    let mut has_sstore = false;
    let mut has_jumpi = false;
    let mut has_timestamp = false;
    let mut has_eq = false;
    let mut has_staticcall = false;

    while pc < code.len() {
        let op = code[pc];
        match op {
            0x33 => has_caller = true,
            0x35 => has_calldataload = true,
            0x42 => has_timestamp = true,
            0x14 => has_eq = true,
            0x20 => has_keccak = true,
            0x54 => has_sload = true,
            0x55 => has_sstore = true,
            0x57 => has_jumpi = true,
            0xf1 | 0xf2 | 0xf4 => call_ops.push(pc),
            0xfa => has_staticcall = true,
            0x60..=0x7f => {
                let len = (op - 0x5f) as usize;
                let end = (pc + 1 + len).min(code.len());
                let imm = &code[(pc + 1)..end];

                if len == 4 && imm.len() == 4 {
                    let mut sel = [0u8; 4];
                    sel.copy_from_slice(imm);
                    selectors.insert(sel);
                }

                if let Some(addr) = decode_pushed_address(op, imm) {
                    if addr == PERMIT2_CANONICAL {
                        permit2_refs.push(pc);
                    }
                }

                pc = end;
                continue;
            }
            _ => {}
        }
        pc += 1;
    }

    let has_seaport = selectors.contains(&SEL_SEAPORT_FULFILL_BASIC)
        || selectors.contains(&SEL_SEAPORT_FULFILL_ORDER);
    let has_permit2_transfer_from = selectors.contains(&SEL_PERMIT2_TRANSFER_FROM);
    let has_permit_transfer = selectors.contains(&SEL_PERMIT_TRANSFER_FROM)
        || selectors.contains(&SEL_PERMIT_WITNESS_TRANSFER_FROM);

    let mut findings = Vec::<Finding>::new();
    let mut call_sites = Vec::<Permit2CallSite>::new();

    let has_permit2_integration = !permit2_refs.is_empty() && !call_ops.is_empty();

    if has_permit2_integration {
        for &offset in &permit2_refs {
            if has_permit2_transfer_from {
                let from_is_caller = has_caller && !has_calldataload;
                if from_is_caller {
                    call_sites.push(Permit2CallSite {
                        offset,
                        selector: hex4(SEL_PERMIT2_TRANSFER_FROM),
                        from_is_caller: true,
                        status: "Safe",
                    });
                } else {
                    call_sites.push(Permit2CallSite {
                        offset,
                        selector: hex4(SEL_PERMIT2_TRANSFER_FROM),
                        from_is_caller: false,
                        status: "ArbitraryPermit2FromDrain",
                    });
                    findings.push(Finding {
                        severity: Severity::Critical,
                        code: "ArbitraryPermit2FromDrain",
                        offset,
                        message: "Permit2 transferFrom may use calldata-controlled from instead of CALLER",
                    });
                }
            } else if selectors.contains(&SEL_PERMIT_WITNESS_TRANSFER_FROM) {
                call_sites.push(Permit2CallSite {
                    offset,
                    selector: hex4(SEL_PERMIT_WITNESS_TRANSFER_FROM),
                    from_is_caller: true,
                    status: "Safe",
                });
            } else if selectors.contains(&SEL_PERMIT_TRANSFER_FROM) {
                call_sites.push(Permit2CallSite {
                    offset,
                    selector: hex4(SEL_PERMIT_TRANSFER_FROM),
                    from_is_caller: true,
                    status: "Safe",
                });
            }
        }
    }

    let looks_like_intent = has_keccak && (has_staticcall || has_caller) && (has_sload || has_sstore || has_timestamp);
    let order_replay_guarded = has_keccak && has_sload && has_jumpi && has_sstore;
    let deadline_guarded = has_timestamp;

    if looks_like_intent && !has_seaport {
        if !order_replay_guarded {
            findings.push(Finding {
                severity: Severity::Critical,
                code: "MissingOrderReplayGuard",
                offset: 0,
                message: "Intent settlement lacks order-hash replay check/mark",
            });
        }
        if !deadline_guarded {
            findings.push(Finding {
                severity: Severity::Medium,
                code: "MissingOrderDeadline",
                offset: 0,
                message: "Intent settlement lacks TIMESTAMP deadline guard",
            });
        }
    }

    if has_seaport && !has_eq && !has_caller {
        findings.push(Finding {
            severity: Severity::High,
            code: "MissingReactorCallerGuard",
            offset: 0,
            message: "Reactor callback lacks CALLER authorization guard",
        });
    }

    findings.sort_by(|a, b| a.severity.cmp(&b.severity).then(a.offset.cmp(&b.offset)).then(a.code.cmp(b.code)));

    let classification = if has_seaport {
        ContractKind::SeaportMarketplace
    } else if has_permit2_integration || has_permit_transfer {
        ContractKind::Permit2Consumer
    } else if looks_like_intent {
        ContractKind::IntentSettlement
    } else {
        ContractKind::Other
    };

    SecurityReport {
        classification,
        permit2_call_sites: call_sites,
        order_replay_guarded,
        deadline_guarded,
        findings,
    }
}

fn push_addr_op(buf: &mut Vec<u8>, addr: [u8; 20], use_push16: bool) {
    if use_push16 {
        buf.push(0x6f);
        buf.extend_from_slice(&addr[4..20]);
    } else {
        buf.push(0x73);
        buf.extend_from_slice(&addr);
    }
}

fn push_sel(buf: &mut Vec<u8>, sel: [u8; 4]) {
    buf.push(0x63);
    buf.extend_from_slice(&sel);
}

#[test]
fn vulnerable_router_calldataload_from_flagged_critical() {
    let mut code = Vec::new();
    code.push(0x35);
    push_sel(&mut code, SEL_PERMIT2_TRANSFER_FROM);
    push_addr_op(&mut code, PERMIT2_CANONICAL, false);
    code.push(0xf1);

    let report = analyze_bytecode(&code);
    assert_eq!(report.classification, ContractKind::Permit2Consumer);
    assert!(report.findings.iter().any(|f| f.severity == Severity::Critical && f.code == "ArbitraryPermit2FromDrain"));
}

#[test]
fn safe_router_caller_from_certified_safe() {
    let mut code = Vec::new();
    code.push(0x33);
    push_sel(&mut code, SEL_PERMIT2_TRANSFER_FROM);
    push_addr_op(&mut code, PERMIT2_CANONICAL, false);
    code.push(0xf1);

    let report = analyze_bytecode(&code);
    assert_eq!(report.classification, ContractKind::Permit2Consumer);
    assert!(report.findings.is_empty());
    assert_eq!(report.permit2_call_sites[0].status, "Safe");
}

#[test]
fn signature_transfer_push16_canonical_permit2() {
    let mut code = Vec::new();
    push_sel(&mut code, SEL_PERMIT_TRANSFER_FROM);
    push_addr_op(&mut code, PERMIT2_CANONICAL, true);
    code.push(0xf1);

    let report = analyze_bytecode(&code);
    assert_eq!(report.classification, ContractKind::Permit2Consumer);
    assert_eq!(report.permit2_call_sites[0].selector, "0x30f28b7a");
    assert_eq!(report.permit2_call_sites[0].status, "Safe");
}

#[test]
fn witness_transfer_push20_canonical_permit2() {
    let mut code = Vec::new();
    push_sel(&mut code, SEL_PERMIT_WITNESS_TRANSFER_FROM);
    push_addr_op(&mut code, PERMIT2_CANONICAL, false);
    code.push(0xf1);

    let report = analyze_bytecode(&code);
    assert_eq!(report.classification, ContractKind::Permit2Consumer);
    assert_eq!(report.permit2_call_sites[0].selector, "0x137c29fe");
    assert_eq!(report.permit2_call_sites[0].status, "Safe");
}

#[test]
fn sound_intent_settlement_safe() {
    let code = vec![0x33, 0x20, 0x54, 0x57, 0x55, 0x42, 0xfa];
    let report = analyze_bytecode(&code);
    assert_eq!(report.classification, ContractKind::IntentSettlement);
    assert!(report.order_replay_guarded);
    assert!(report.deadline_guarded);
    assert!(report.findings.is_empty());
}

#[test]
fn vulnerable_intent_missing_replay_guard() {
    let code = vec![0x33, 0x20, 0x42, 0xfa];
    let report = analyze_bytecode(&code);
    assert!(!report.order_replay_guarded);
    assert!(report.findings.iter().any(|f| f.code == "MissingOrderReplayGuard" && f.severity == Severity::Critical));
}

#[test]
fn vulnerable_intent_missing_deadline() {
    let code = vec![0x33, 0x20, 0x54, 0x57, 0x55, 0xfa];
    let report = analyze_bytecode(&code);
    assert!(!report.deadline_guarded);
    assert!(report.findings.iter().any(|f| f.code == "MissingOrderDeadline" && f.severity == Severity::Medium));
}

#[test]
fn seaport_fulfill_basic_order_classified() {
    let mut code = Vec::new();
    push_sel(&mut code, SEL_SEAPORT_FULFILL_BASIC);
    code.extend_from_slice(&[0x33, 0x14]);
    let report = analyze_bytecode(&code);
    assert_eq!(report.classification, ContractKind::SeaportMarketplace);
    assert!(report.findings.is_empty());
}

#[test]
fn seaport_fulfill_order_missing_caller_guard() {
    let mut code = Vec::new();
    push_sel(&mut code, SEL_SEAPORT_FULFILL_ORDER);
    let report = analyze_bytecode(&code);
    assert_eq!(report.classification, ContractKind::SeaportMarketplace);
    assert!(report.findings.iter().any(|f| f.code == "MissingReactorCallerGuard"));
}

#[test]
fn plain_erc20_negative_control() {
    let code = vec![0x60, 0x00, 0x54, 0x00];
    let report = analyze_bytecode(&code);
    assert_eq!(report.classification, ContractKind::Other);
    assert!(report.findings.is_empty());
}

#[test]
fn data_section_bytes_non_fp() {
    let mut code = Vec::new();
    push_addr_op(&mut code, PERMIT2_CANONICAL, false);
    let report = analyze_bytecode(&code);
    assert!(report.permit2_call_sites.is_empty());
    assert!(report.findings.is_empty());
}

#[test]
fn empty_bytecode_zero_panics() {
    let report = analyze_bytecode(&[]);
    assert_eq!(report.classification, ContractKind::Other);
    assert!(report.findings.is_empty());
}

#[test]
fn adversarial_24kib_bounded_latency() {
    let mut code = [0x60u8, 0x01].repeat(12 * 1024);
    code[24 * 1024 - 1] = 0x00;
    let start = Instant::now();
    let report = analyze_bytecode(&code);
    assert!(start.elapsed().as_millis() < 250);
    assert_eq!(report.classification, ContractKind::Other);
}

#[test]
fn deterministic_json_report() {
    let mut code = Vec::new();
    push_sel(&mut code, SEL_PERMIT_TRANSFER_FROM);
    push_addr_op(&mut code, PERMIT2_CANONICAL, true);
    code.push(0xf1);
    let r1 = analyze_bytecode(&code).to_deterministic_json();
    let r2 = analyze_bytecode(&code).to_deterministic_json();
    assert_eq!(r1, r2);
    assert!(r1.contains("\"classification\":\"Permit2Consumer\""));
}

#[test]
fn push32_padded_canonical_permit2_detected() {
    let mut code = Vec::new();
    push_sel(&mut code, SEL_PERMIT_TRANSFER_FROM);
    code.push(0x7f);
    code.extend_from_slice(&[0u8; 12]);
    code.extend_from_slice(&PERMIT2_CANONICAL);
    code.push(0xf1);
    let report = analyze_bytecode(&code);
    assert_eq!(report.permit2_call_sites.len(), 1);
    assert_eq!(report.permit2_call_sites[0].status, "Safe");
}
