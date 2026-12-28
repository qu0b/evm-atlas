//! `CALLCODE` runs the code of another contract on the storage of this one, so a report has to say that it is there.

use evm_re::analyze_bytecode;

#[test]
fn callcode_is_counted() {
    // sload(0), then a call of the caller's contract without input and output.
    for (op, value, expected) in [
        (0xf1, "5f", [1, 0, 0]),
        (0xf4, "", [0, 1, 0]),
        (0xf2, "5f", [0, 0, 1]),
    ] {
        let code = format!("5f5450 5f5f5f5f {value} 33 5a {op:x} 00").replace(' ', "");
        let (analysis, _, _) = analyze_bytecode(&hex::decode(code).unwrap());
        let calls = &analysis.symbolic;
        let counts = [
            calls.external_call_count,
            calls.delegatecall_count,
            calls.callcode_count,
        ];
        assert_eq!(counts, expected, "{op:#x}");
        // Reports without it look as before.
        let json = serde_json::to_value(calls).unwrap();
        assert_eq!(json.get("callcode_count").is_some(), op == 0xf2);
    }
}
