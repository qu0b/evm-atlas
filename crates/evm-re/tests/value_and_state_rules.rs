//! What a dispatcher and a function body prove about call value, libraries, builtins, and memory.
//!
//! Compiled from the sources below (optimizer on unless noted, no metadata where possible), with
//! `0xc02a..6cc2` patched in as the contract's own address, the way deployment does it.
//!
//! `SPILLED`: solc 0.8.28 via-IR for `paris`, 100 runs. `mix0` keeps so many values alive that solc
//! moves the dispatcher's calldata offset to memory: `mstore(0x80, 0) .. calldataload(mload(0x80))`.
//!
//! ```text
//! interface I { function f(uint) external view returns (uint); function g(uint, uint) external; }
//! contract C {
//!     event E(uint, uint);
//!     uint t; uint[][9999] d; mapping(uint => uint) m; mapping(uint => mapping(uint => uint)) q;
//!     function set(uint x) external { t = x; }
//!     function pay() external payable {}
//!     function get() external view returns (uint) { return t; }
//!     function mix0(uint x, bytes calldata z) external returns (bytes memory) {
//!         uint v0 = q[x][0]; uint v1 = m[x+1]; uint v2 = q[x][2]; uint v4 = m[x+4];
//!         uint v5 = m[x+5]; uint v6 = d[6].length; uint v7 = q[x][7]; uint v8 = m[x+8];
//!         uint v9 = m[x+9]; uint v11 = q[x][11]; uint v12 = m[x+12]; uint v13 = d[13].length;
//!         uint v14 = d[14].length; uint v15 = I(msg.sender).f(x+15);
//!         require(v0 > v7, "no"); I(msg.sender).g(v2, v1); require(v6 > v5, "no");
//!         require(v9 > v4, "no"); emit E(v12, v8); m[v13] = v11; require(v14 > v2, "no");
//!         return z;
//!     }
//! }
//! library L {
//!     struct S { uint a; mapping(uint => uint) m; }
//!     function read(S storage s, uint k) public view returns (uint) { return s.m[k]; }
//!     function write(S storage s, uint k) public { s.m[k] = k; }
//!     function clear(S storage s, uint k) public { s.m[k] = 0; }
//!     function inc(uint k) public pure returns (uint) { return k ^ 5; }
//! }
//! contract V {
//!     uint t; address private immutable self = address(this);
//!     function must() external payable { require(msg.value != 0); t = 1; }
//!     function floor(uint x) external payable { require(msg.value >= x); t = x; }
//!     function off() external payable { revert(); }
//!     function plain() external { t = 2; }
//!     function upgrade(uint x) external payable { require(address(this) != self); t = x; }
//! }
//! contract P {
//!     function h(uint x) external pure returns (bytes32) { return sha256(abi.encode(x)); }
//!     function r(bytes32 d, uint8 v, bytes32 a, bytes32 b) external pure returns (address) {
//!         return ecrecover(d, v, a, b);
//!     }
//!     function ext(address a) external view returns (bool ok) { (ok,) = a.staticcall(""); }
//!     function low(uint x) external view returns (bool ok) {
//!         (ok,) = address(9).staticcall(abi.encode(x));
//!     }
//!     function pay4() external returns (bool ok) { (ok,) = address(4).call{value: 1}(""); }
//!     function call4() external returns (bool ok) { (ok,) = address(4).call(""); }
//! }
//! ```

use evm_re::selector::FunctionEntry;
use evm_re::selector::Mutability::{self, Nonpayable, Payable, Pure, View};
use evm_re::{analyze_bytecode, decode_hex_bytecode};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

const SPILLED: &str = "60a080604052600436101561001357600080fd5b60006080526080513560e01c9081631b9265b8146103e4578163\
     60fe47b1146103c85781636d4ce63c146103ab575063eb5563081461005157600080fd5b3461035a576040366003\
     19011261035a5760243560043567ffffffffffffffff821161035a573660238301121561035a5781600401359067\
     ffffffffffffffff821161035a57366024838501011161035a578060805152612711602052604060805120608051\
     60805152602052604060805120549060018101808211610393576080515261271060205260406080512054918160\
     80515261271160205260406080512060026080515260205260406080512054916004810180821161039357608051\
     52612710602052604060805120549060058101808211610393576080515261271060205260406080512054600754\
     82608051526127116020526040608051206007608051526020526040608051205492600881018082116103935760\
     80515261271060205260406080512054600982018083116103935760805152612710602052604060805120549882\
     60805152612711602052604060805120600b608051526020526040608051205496600c8401808511610393576080\
     51526127106020526040608051205493600e5497600f549a600f8301831161039357600f6040519363b3de648b60\
     e01b8552016004840152602083602481335afa801561034d57610360575b61022292501161042f565b333b156103\
     5a576040519163073596b960e21b83528a6004840152602483015260805182604481608051335af19a8b1561034d\
     576102927f85208890daa7be9cd9fdad8086c3160be23e8311b12b6ec707334c53be63a743976040976102989561\
     02ba9f61033b575b501161042f565b1161042f565b82519182526020820152a16080515261271060205260406080\
     5120551161042f565b6040519181906024906102d7601f8401601f1916602001866103f7565b8285520160208401\
     37602060805191830101526040519060208252818151918260208301526080515b83811061032357505060409160\
     8051838284010152601f80199101168101030190f35b60208282018101516040878401015285935001610300565b\
     608051610347916103f7565b3861028b565b6040513d608051823e3d90fd5b60805180fd5b6020833d6020116103\
     8b575b81610379602093836103f7565b8101031261035a576102229250610217565b3d915061036c565b634e487b\
     7160e01b6080515260116004526024608051fd5b3461035a5760805136600319011261035a576020906080515481\
     52f35b3461035a57602036600319011261035a57608051600435815580f35b60805136600319011261035a576080\
     5180f35b90601f8019910116810190811067ffffffffffffffff82111761041957604052565b634e487b7160e01b\
     600052604160045260246000fd5b1561043657565b60405162461bcd60e51b815260206004820152600260248201\
     52616e6f60f01b6044820152606490fd";
const LIBRARIES: [(&str, &str); 4] = [
    (
        "solc 0.4.26",
        "73c02aaa39b223fe8d0a0e5c4f27ead9083c756cc230146080604052600436106100785763ffffffff7c01000000\
     00000000000000000000000000000000000000000000000000600035041663348a424f811461007d578063790265\
     7b1461009d578063812600df146100ba578063dda29d3c146100c5575b600080fd5b61008b6004356024356100e0\
     565b60408051918252519081900360200190f35b8180156100a957600080fd5b506100b86004356024356100f656\
     5b005b61008b60043561010b565b8180156100d157600080fd5b506100b8600435602435610111565b6000908152\
     600191909101602052604090205490565b60008181526001909201602052604090912055565b60051890565b6000\
     908152600190910160205260408120555600a165627a7a723058205ae5ec2ea0ffc47327f66d4ec1407c8ffd8423\
     a8d47dd57b36054720fe6405a90029",
    ),
    (
        "solc 0.8.28",
        "73c02aaa39b223fe8d0a0e5c4f27ead9083c756cc23014608060405260043610610055575f3560e01c8063348a42\
     4f146100595780637902657b1461008e578063812600df146100be578063dda29d3c146100d2575b5f5ffd5b6100\
     7c6100673660046100ff565b5f908152600191909101602052604090205490565b60405190815260200160405180\
     910390f35b818015610099575f5ffd5b506100bc6100a83660046100ff565b5f8181526001909201602052604090\
     912055565b005b61007c6100cc36600461011f565b60051890565b8180156100dd575f5ffd5b506100bc6100ec36\
     60046100ff565b5f90815260019091016020526040812055565b5f5f60408385031215610110575f5ffd5b505080\
     35926020909101359150565b5f6020828403121561012f575f5ffd5b503591905056",
    ),
    (
        "solc 0.8.13 via-ir",
        "608080604052307f000000000000000000000000c02aaa39b223fe8d0a0e5c4f27ead9083c756cc2146004361015\
     610037575b600080fd5b600091823560e01c908163348a424f146100a1575080637902657b146100935780638126\
     00df146100885763dda29d3c1461007157600080fd5b610085575061007e61010e565b3880600080fd5b80fd5b50\
     505061007e6100f2565b50610085575061007e6100d3565b60209060408560016100b2366100bd565b8352018452\
     20548152f35b6040906003190112610032576004359060243590565b5060016100df366100bd565b600081815291\
     9092016020526040902055005b5060203660031901126100325760206040516005600435188152f35b5060016101\
     1a366100bd565b60009081529101602052604081205500fea264697066735822122025da8e3d47a8a95e4baa5743\
     d7f0bab6cf52080db85165b6c2c5ef22aed6c9ea64736f6c634300080d0033",
    ),
    (
        "solc 0.8.28 via-ir, unoptimized",
        "6080604052307f000000000000000000000000c02aaa39b223fe8d0a0e5c4f27ead9083c756cc214156004361015\
     610037575b61020d565b6100415f35610090565b8063348a424f1461008b5780637902657b146100815780638126\
     00df1461007c5763dda29d3c1461007357505f610032565b6101e357610167565b6101b8565b5061017057610167\
     565b61013b565b60e01c90565b60405190565b5f80fd5b90565b6100ac816100a0565b036100b357565b5f80fd5b\
     905035906100c4826100a3565b565b90565b6100d2816100c6565b036100d957565b5f80fd5b905035906100ea82\
     6100c9565b565b91906040838203126101145780610108610111925f86016100b7565b936020016100dd565b9056\
     5b61009c565b610122906100c6565b9052565b9190610139905f60208501940190610119565b565b610163610152\
     61014c3660046100ec565b90610273565b61015a610096565b91829182610126565b0390f35b5f80fd5b5f019056\
     5b61018461017e3660046100ec565b906102d2565b61018c610096565b806101968161016b565b0390f35b906020\
     828203126101b3576101b0915f016100dd565b90565b61009c565b6101df6101ce6101c936600461019a565b6103\
     09565b6101d6610096565b91829182610126565b0390f35b6101f76101f13660046100ec565b9061033f565b6101\
     ff610096565b806102098161016b565b0390f35b5f80fd5b5f90565b90565b61022c610227610231926100c6565b\
     610215565b6100c6565b90565b9061023e90610218565b5f5260205260405f2090565b5f1c90565b90565b61025e\
     6102639161024a565b61024f565b90565b6102709054610252565b90565b61029191600161028c92610285610211\
     565b5001610234565b610266565b90565b5f1b90565b906102a55f1991610294565b9181191691161790565b9056\
     5b906102c76102c26102ce92610218565b6102af565b8254610299565b9055565b6102e36102e892600181930161\
     0234565b6102b2565b565b90565b6103016102fc610306926102ea565b610215565b6100c6565b90565b61031161\
     0211565b5061031c60056102ed565b1890565b90565b61033761033261033c92610320565b610215565b6100c656\
     5b90565b61035861035d9260016103515f610323565b9301610234565b6102b2565b56",
    ),
];
const VALUE: [(&str, &str); 2] = [
    (
        "solc 0.8.0",
        "60806040526004361060445760003560e01c806345977d03146049578063504f5e5614605a57806359748c981460\
     695780636626b26d14607b5780639acfe6ef146081575b600080fd5b6058605436600460e4565b6087565b005b60\
     58606536600460e4565b60c1565b348015607457600080fd5b50605860cd565b60586044565b605860d4565b3060\
     01600160a01b037f000000000000000000000000c02aaa39b223fe8d0a0e5c4f27ead9083c756cc216141560bc57\
     600080fd5b600055565b8034101560bc57600080fd5b6002600055565b3460dd57600080fd5b6001600055565b60\
     006020828403121560f4578081fd5b503591905056fea26469706673582212204e712519b5ce12663257a74ce98c\
     bbe3128f874f1b994b6a0731a156767f410064736f6c63430008000033",
    ),
    (
        "solc 0.8.28 via-ir",
        "6004361015600b575f80fd5b5f3560e01c806345977d0314608a578063504f5e5614607257806359748c9814605e\
     5780636626b26d14605a57639acfe6ef146045575f80fd5b5f366003190112605a573415605a5760015f55005b5f\
     80fd5b34605a575f366003190112605a5760025f55005b6020366003190112605a57600435803410605a575f5500\
     5b6020366003190112605a57307f000000000000000000000000c02aaa39b223fe8d0a0e5c4f27ead9083c756cc2\
     6001600160a01b031614605a576004355f5500",
    ),
];
const BUILTINS: &str = "6080806040526004361015610012575f80fd5b5f3560e01c90816310c888cd146101ae575080633dd49939146101\
     79578063c8631edb14610114578063cb97492a146100b4578063d49d4213146100905763d715c6921461005e575f\
     80fd5b3461008c575f36600319011261008c5760205f8080808060045af161008161021f565b5060405190151581\
     52f35b5f80fd5b3461008c575f36600319011261008c5760205f808080600160045af161008161021f565b346100\
     8c57602036600319011261008c5760205f6040518281019060043582528381526100e26040826101e9565b604051\
     918291518091835e8101838152039060025afa156101095760205f51604051908152f35b6040513d5f823e3d90fd\
     5b3461008c57608036600319011261008c5760243560ff811680910361008c575f60806020926040519060043582\
     52848201526044356040820152606435606082015282805260015afa15610109575f516040516001600160a01b03\
     9091168152602090f35b3461008c57602036600319011261008c576004356001600160a01b038116810361008c57\
     5f8080806020945afa61008161021f565b3461008c57602036600319011261008c575f8082602080940190600435\
     82528481526101db6040826101e9565b519060095afa61008161021f565b90601f8019910116810190811067ffff\
     ffffffffffff82111761020b57604052565b634e487b7160e01b5f52604160045260245ffd5b3d15610259573d90\
     67ffffffffffffffff821161020b576040519161024e601f8201601f1916602001846101e9565b82523d5f602084\
     013e565b60609056";
fn functions(code: &[u8]) -> Vec<FunctionEntry> {
    analyze_bytecode(code).0.dispatch.functions
}

fn bytes(hex: &str) -> Vec<u8> {
    decode_hex_bytecode(hex).expect("valid hex")
}

fn labels(hex: &str) -> BTreeMap<String, Mutability> {
    functions(&bytes(hex))
        .into_iter()
        .map(|f| (f.selector, f.mutability))
        .collect()
}

fn expected(functions: &[(&str, Mutability)]) -> BTreeMap<String, Mutability> {
    functions
        .iter()
        .map(|&(selector, mutability)| (selector.to_string(), mutability))
        .collect()
}

#[test]
fn a_dispatcher_whose_variables_were_moved_to_memory_is_followed() {
    let abi = expected(&[
        ("0x1b9265b8", Payable),    // pay()
        ("0x60fe47b1", Nonpayable), // set(uint256)
        ("0x6d4ce63c", View),       // get()
        ("0xeb556308", Nonpayable), // mix0(uint256,bytes)
    ]);
    assert_eq!(labels(SPILLED), abi);
}

/// `setup`, then `calldataload(mload(0x1c0)) >> 224 == 0xaabbccdd`, then a body that stops.
fn spilled_offset(setup: &[u8]) -> bool {
    let mut code = setup.to_vec();
    code.extend([0x61, 0x01, 0xc0, 0x51, 0x35, 0x60, 0xe0, 0x1c]);
    code.extend([0x63, 0xaa, 0xbb, 0xcc, 0xdd, 0x14]);
    let body = code.len() + 6;
    code.extend([0x60, body as u8, 0x57, 0x5f, 0x5f, 0xfd, 0x5b, 0x00]);
    let found = functions(&code);
    assert!(found.len() <= 1);
    found.iter().any(|f| f.selector == "0xaabbccdd")
}

#[test]
fn memory_is_known_only_where_the_writes_are() {
    const STORE_ZERO: [u8; 5] = [0x5f, 0x61, 0x01, 0xc0, 0x52]; // mstore(0x1c0, 0)
    let after = |write: &[u8]| spilled_offset(&[&STORE_ZERO, write].concat());

    assert!(spilled_offset(&[]), "fresh memory is zero");
    assert!(after(&[]));
    // mstore(0x1e0, caller()), mstore(0x1a0, caller()): the neighbours.
    assert!(after(&[0x33, 0x61, 0x01, 0xe0, 0x52]));
    assert!(after(&[0x33, 0x61, 0x01, 0xa0, 0x52]));
    // calldatacopy(0x220, 0, calldatasize()) has an unknown length, so it may touch anything
    // above, and is treated as touching everything.
    assert!(!after(&[0x36, 0x5f, 0x61, 0x02, 0x20, 0x37]));
    // calldatacopy(0x220, 0, 0x1000): a long copy above the variable.
    assert!(after(&[0x61, 0x10, 0x00, 0x5f, 0x61, 0x02, 0x20, 0x37]));

    for (name, write) in [
        (
            "another constant",
            [0x60, 0x04, 0x61, 0x01, 0xc0, 0x52].as_slice(),
        ),
        ("unknown word", &[0x33, 0x61, 0x01, 0xc0, 0x52]),
        ("overlap from below", &[0x33, 0x61, 0x01, 0xa1, 0x52]),
        ("overlap from above", &[0x33, 0x61, 0x01, 0xdf, 0x52]),
        ("single byte", &[0x33, 0x61, 0x01, 0xdf, 0x53]),
        ("unknown address", &[0x5f, 0x33, 0x52]),
        // calldatacopy(0x80, 0, 0x1000)
        (
            "long copy across it",
            &[0x61, 0x10, 0x00, 0x5f, 0x60, 0x80, 0x37],
        ),
    ] {
        assert!(!after(write), "{name}");
    }
}

#[test]
fn library_functions_are_never_payable() {
    let abi = expected(&[
        ("0x348a424f", View),       // read(L.S storage,uint256)
        ("0x7902657b", Nonpayable), // write(L.S storage,uint256)
        ("0xdda29d3c", Nonpayable), // clear(L.S storage,uint256)
        ("0x812600df", Pure),       // inc(uint256)
    ]);
    for (name, hex) in LIBRARIES {
        assert_eq!(labels(hex), abi, "{name}");
        // They do accept value when called directly; only the language rules it out.
        assert!(
            functions(&bytes(hex))
                .iter()
                .all(|f| !f.has_nonpayable_guard),
            "{name}"
        );
    }
}

/// `upgrade` compares `ADDRESS` with the contract's own address too, but as a UUPS check in its
/// body. `must` and `floor` revert for some values, `off` for all, and none rejects value as such.
#[test]
fn payable_functions_with_conditions_stay_payable() {
    let abi = expected(&[
        ("0x9acfe6ef", Payable),    // must()
        ("0x504f5e56", Payable),    // floor(uint256)
        ("0x6626b26d", Payable),    // off()
        ("0x45977d03", Payable),    // upgrade(uint256)
        ("0x59748c98", Nonpayable), // plain()
    ]);
    for (name, hex) in VALUE {
        assert_eq!(labels(hex), abi, "{name}");
    }
}

#[test]
fn builtin_precompiles_do_not_access_state() {
    let abi = expected(&[
        ("0xcb97492a", Pure),       // h(uint256): sha256
        ("0xc8631edb", Pure),       // r(bytes32,uint8,bytes32,bytes32): ecrecover
        ("0x3dd49939", View),       // ext(address)
        ("0x10c888cd", View),       // low(uint256): a precompile no builtin uses
        ("0xd49d4213", Nonpayable), // pay4(): sends value
        // Declared nonpayable, because solc does not look at the target. Nothing is changed.
        ("0xd715c692", Pure), // call4()
    ]);
    assert_eq!(labels(BUILTINS), abi);
}

/// Label of a function whose body is `body`, behind the nonpayable check of solc.
fn body_label(body: &[u8]) -> Mutability {
    let mut code = vec![0x5f, 0x35, 0x60, 0xe0, 0x1c];
    code.extend([0x63, 0xaa, 0xbb, 0xcc, 0xdd, 0x14, 0x60, 0x12, 0x57]);
    code.extend([0x5f, 0x5f, 0xfd, 0xfe]);
    code.extend([0x5b, 0x34, 0x15, 0x60, 0x1a, 0x57, 0x5f, 0xfd, 0x5b]); // 0x12..0x1b
    code.extend(body);
    code.push(0x00);
    let found = functions(&code);
    assert_eq!(found.len(), 1);
    found[0].mutability
}

#[test]
fn only_known_builtin_targets_are_exempt() {
    let staticcall = |to: &[u8]| {
        let args = [&[0x5f, 0x5f, 0x5f, 0x5f], to, &[0x5a, 0xfa]].concat();
        body_label(&args)
    };
    for to in 1..=4 {
        assert_eq!(staticcall(&[0x60, to]), Pure, "precompile {to}");
    }
    assert_eq!(
        staticcall(&[0x5f]),
        View,
        "address zero is not a precompile"
    );
    assert_eq!(staticcall(&[0x60, 0x05]), View);
    assert_eq!(staticcall(&[0x33]), View, "caller");
    // The same low bytes in a full address: 0x01..04.
    let mut long = vec![0x73, 0x01];
    long.extend([0; 18]);
    long.push(0x04);
    assert_eq!(staticcall(&long), View);

    // call(gas, 4, value, 0, 0, 0, 0)
    let call = |value: &[u8]| {
        let head = [0x5f, 0x5f, 0x5f, 0x5f].as_slice();
        body_label(&[head, value, &[0x60, 0x04, 0x5a, 0xf1]].concat())
    };
    assert_eq!(call(&[0x5f]), Pure);
    assert_eq!(call(&[0x60, 0x01]), Nonpayable, "sends value");
    assert_eq!(call(&[0x34]), Nonpayable, "sends an unknown value");
    // delegatecall(gas, 4, 0, 0, 0, 0) is left alone, and so is `gasleft()` as a value.
    let delegate = [0x5f, 0x5f, 0x5f, 0x5f, 0x60, 0x04, 0x5a, 0xf4];
    assert_eq!(body_label(&delegate), Nonpayable);
    assert_eq!(body_label(&[0x5a, 0x50]), View);
}

/// Whether a function with this body (placed at 0x13, `0x0e` reverts) rejects a call value.
fn rejects_value(body: &[u8]) -> bool {
    let mut code = vec![0x5f, 0x35, 0x60, 0xe0, 0x1c];
    code.extend([0x63, 0xaa, 0xbb, 0xcc, 0xdd, 0x14, 0x60, 0x13, 0x57]);
    code.extend([0x5b, 0x5f, 0x5f, 0xfd, 0xfe, 0x5b]);
    code.extend(body);
    let found = functions(&code);
    assert_eq!(found.len(), 1);
    found[0].has_nonpayable_guard
}

#[test]
fn rejecting_value_means_no_path_succeeds_with_it() {
    // Vyper checks array arguments in a loop first:
    // for i in 0..8 { if calldataload(i) >> 160 revert }, then `if callvalue revert`.
    let looped = [
        0x5f, 0x5b, 0x80, 0x35, 0x60, 0xa0, 0x1c, 0x60, 0x0e,
        0x57, // 0x14: i = 0; loop at 0x15
        0x60, 0x01, 0x01, 0x80, 0x60, 0x08, 0x11, 0x60, 0x15, 0x57, // while (8 > ++i)
        0x34, 0x60, 0x0e, 0x57, 0x00,
    ];
    assert!(rejects_value(&looped));
    // However many elements the array has.
    let mut long = looped;
    long[15] = 0xff;
    assert!(rejects_value(&long));
    // The same without the check.
    let mut unchecked = looped;
    unchecked[20] = 0x5f;
    assert!(!rejects_value(&unchecked));
    unchecked[15] = 0xff;
    assert!(!rejects_value(&unchecked));

    // Checked on one side of a branch only: if (caller) { if (callvalue) revert }
    let one_sided = [
        0x33, 0x60, 0x19, 0x57, 0x00, // 0x14
        0x5b, 0x34, 0x60, 0x0e, 0x57, 0x00, // 0x19
    ];
    assert!(!rejects_value(&one_sided));
    // Checked on both sides.
    let both = [
        0x33, 0x60, 0x1d, 0x57, 0x34, 0x60, 0x0e, 0x57, 0x00, // 0x14
        0x5b, 0x34, 0x60, 0x0e, 0x57, 0x00, // 0x1d
    ];
    assert!(rejects_value(&both));

    // require(msg.value != 0): the check of a nonpayable function with the branches swapped.
    assert!(!rejects_value(&[0x34, 0x15, 0x60, 0x0e, 0x57, 0x00]));
    // Fails for any value, checks it or not: says nothing without a check.
    assert!(!rejects_value(&[0x5f, 0x5f, 0xfd]));
    // A target that cannot be known.
    assert!(!rejects_value(&[0x33, 0x56]));
}

#[test]
fn truncated_and_corrupted_runtimes_never_panic() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed as usize
    };
    for hex in [SPILLED, LIBRARIES[2].1, VALUE[1].1, BUILTINS] {
        let code = bytes(hex);
        for len in (0..code.len()).step_by(5) {
            functions(&code[..len]);
        }
        for _ in 0..60 {
            let mut mutated = code.clone();
            for _ in 0..3 {
                let at = next() % mutated.len();
                mutated[at] = next() as u8;
            }
            functions(&mutated);
        }
    }
}

/// Time this thread has been running, where Linux reports it. The analysis runs on the calling
/// thread, and other processes must not count towards its bound.
fn cpu_time() -> Option<Duration> {
    let stat = std::fs::read_to_string("/proc/thread-self/schedstat").ok()?;
    let nanos = stat.split_whitespace().next()?.parse().ok()?;
    Some(Duration::from_nanos(nanos))
}

#[test]
fn hostile_memory_and_value_checks_are_bounded() {
    let selector = [0x5f, 0x35, 0x60, 0xe0, 0x1c];
    // Fill the tracked memory, then fork 1024 ways and write to every copy.
    let mut forks = selector.to_vec();
    for word in 0..64u16 {
        forks.extend([0x33, 0x61]);
        forks.extend((word * 32).to_be_bytes());
        forks.push(0x52);
    }
    for _ in 0..40 {
        forks.extend([0x61, 0x04, 0x00, 0x81, 0x06, 0x5f, 0x52]);
    }
    // 900 functions share a body that loops on unknown conditions and never settles.
    let mut shared = selector.to_vec();
    for i in 0..900u32 {
        shared.extend([0x80, 0x63]);
        shared.extend((0x0100_0000 + i).to_be_bytes());
        shared.extend([0x14, 0x61, 0x40, 0x00, 0x57]);
    }
    shared.resize(0x4000, 0xfe);
    for _ in 0..200 {
        shared.extend([0x5b, 0x60, 0x01, 0x01, 0x33, 0x61, 0x40, 0x00, 0x57]);
    }

    let started = Instant::now();
    let before = cpu_time();
    functions(&forks);
    assert_eq!(functions(&shared).len(), 900);
    let spent = match (before, cpu_time()) {
        (Some(before), Some(after)) => after - before,
        _ => started.elapsed(),
    };
    assert!(spent < Duration::from_secs(5), "{spent:?}");
}

/// The label of a function with this body, padded in front with `padding` empty blocks.
fn padded_label(padding: usize, body: &[u8]) -> Mutability {
    let mut code = vec![0x5f, 0x35, 0x60, 0xe0, 0x1c];
    code.extend([0x63, 0xaa, 0xbb, 0xcc, 0xdd, 0x14, 0x60, 0x13, 0x57]);
    code.extend([0x5b, 0x5f, 0x5f, 0xfd, 0xfe]);
    code.extend([0x5b, 0x34, 0x60, 0x0e, 0x57]);
    code.resize(code.len() + padding, 0x5b);
    code.extend(body);
    let found = functions(&code);
    assert_eq!(found.len(), 1);
    found[0].mutability
}

#[test]
fn a_write_behind_many_blocks_is_never_reported_as_view() {
    let store = [0x60, 0x01, 0x5f, 0x55, 0x00];
    // From trivially reachable to beyond any exploration budget.
    for padding in [0, 2_040, 2_100, 5_000, 16_500, 20_000] {
        assert_eq!(padded_label(padding, &store), Nonpayable, "{padding}");
    }
    // A long function that was explored to its end keeps the label its code deserves.
    for padding in [0, 2_100, 5_000] {
        assert_eq!(padded_label(padding, &[0x00]), Pure, "{padding}");
        let load = [0x5f, 0x54, 0x50, 0x00];
        assert_eq!(padded_label(padding, &load), View, "{padding}");
    }
}

/// The budget can end between the two sides of a branch, and the side that was still entered may be
/// one that is known anyway, such as a shared revert block. Then nothing about the branch itself
/// looks unfinished except the side that is missing.
#[test]
fn a_write_on_the_side_of_a_branch_that_was_dropped_is_never_reported_as_view() {
    // if (caller) revert at the shared 0x0e; store
    let store = [0x33, 0x60, 0x0e, 0x57, 0x60, 0x01, 0x5f, 0x55, 0x00];
    // The one function of this contract gets 16384 states.
    for padding in 16_378..16_386 {
        assert_eq!(padded_label(padding, &store), Nonpayable, "{padding}");
        // The same length inside a helper, so the budget can end between it and its return.
        let back = 0x18 + 3 + padding + 1;
        let mut helper = vec![0x61, (back >> 8) as u8, back as u8];
        helper.resize(helper.len() + padding, 0x5b);
        helper.extend([0x56, 0x5b, 0x60, 0x01, 0x5f, 0x55, 0x00]);
        assert_eq!(padded_label(0, &helper), Nonpayable, "{padding}");
    }
}

/// Body for `padded_label(0, ..)`: a call into `depth` helpers that each call the next one twice,
/// then `rest`. The code is small, but it has `2^depth` call stacks.
fn behind_nested_calls(depth: usize, rest: &[u8]) -> Vec<u8> {
    const BODY: usize = 0x18;
    let push2 = |to: usize| [0x61, (to >> 8) as u8, to as u8];
    let call = |back: usize, to: usize| [push2(back), push2(to)].concat();
    let helpers = BODY + 8 + rest.len();
    let mut code = call(BODY + 7, helpers);
    code.extend([0x56, 0x5b]);
    code.extend(rest);
    for level in 0..depth {
        // jumpdest; call next; jumpdest; call next; jumpdest; return
        let at = helpers + level * 18;
        code.push(0x5b);
        for back in [at + 8, at + 16] {
            code.extend(call(back, at + 18));
            code.extend([0x56, 0x5b]);
        }
        code.push(0x56);
    }
    code.extend([0x5b, 0x56]);
    code
}

/// The budget can also be spent on blocks that are all known already.
#[test]
fn a_write_behind_many_call_stacks_is_never_reported_as_view() {
    for depth in [0, 1, 6] {
        let store = behind_nested_calls(depth, &[0x60, 0x01, 0x5f, 0x55, 0x00]);
        assert_eq!(padded_label(0, &store), Nonpayable, "{depth}");
    }
    for depth in [0, 1, 6] {
        let load = behind_nested_calls(depth, &[0x5f, 0x54, 0x50, 0x00]);
        assert_eq!(padded_label(0, &load), View, "{depth}");
        let stop = behind_nested_calls(depth, &[0x00]);
        assert_eq!(padded_label(0, &stop), Pure, "{depth}");
    }
}

/// `before`, which ends in a jump to an unknown target, then a jump target with `tail`. The body
/// starts at 0x18, and `before` contains the address of that target.
fn behind_unknown_jump(before: &[u8], tail: &[u8]) -> Mutability {
    padded_label(0, &[before, &[0x5b], tail].concat())
}

/// The target of a jump that comes out of memory is one that the code wrote down somewhere, so the label depends
/// on what the function could find there. For computed ones see `computed_jumps.rs`.
#[test]
fn an_unknown_jump_may_land_on_every_address_the_function_wrote() {
    let (store, load) = ([0x60, 0x01, 0x5f, 0x55, 0x00], [0x5f, 0x54, 0x50, 0x00]);
    for (name, before) in [
        // jump(0x1e & mload(0))
        ("literal", [0x60, 0x1e, 0x5f, 0x51, 0x16, 0x56].as_slice()),
        // The same with solc's pair of creation and runtime address: 0x11 << 32 | 0x25.
        (
            "function pointer",
            &[0x67, 0, 0, 0, 0x11, 0, 0, 0, 0x25, 0x5f, 0x51, 0x16, 0x56],
        ),
        // 6 + PC, the way Vyper before 0.3 writes return addresses.
        (
            "relative",
            &[0x60, 0x06, 0x58, 0x01, 0x5f, 0x51, 0x16, 0x56],
        ),
    ] {
        assert_eq!(behind_unknown_jump(before, &store), Nonpayable, "{name}");
        assert_eq!(behind_unknown_jump(before, &load), View, "{name}");
    }
    for (name, before) in [
        // mload(0x1f), sload(0x1f): equal to an address by chance.
        ("memory", [0x60, 0x1f, 0x51, 0x50, 0x5f, 0x51, 0x56]),
        ("storage", [0x60, 0x1f, 0x54, 0x50, 0x5f, 0x51, 0x56]),
        // The first word of the calldata begins with the selector, so a jump there always fails.
        (
            "memory, calldata",
            [0x60, 0x1f, 0x51, 0x50, 0x5f, 0x35, 0x56],
        ),
        (
            "storage, calldata",
            [0x60, 0x1f, 0x54, 0x50, 0x5f, 0x35, 0x56],
        ),
        // 0x20 is not a jump target. (As a mask, it would say that the target is 0 or 0x20.)
        ("other number", [0x60, 0x20, 0x5f, 0x51, 0x80, 0x56, 0xfe]),
    ] {
        assert_eq!(behind_unknown_jump(&before, &store), View, "{name}");
    }
    // In code with two-byte addresses, a one-byte literal is data.
    let mut long = store.to_vec();
    long.resize(0x100, 0xfe);
    let one_byte = [0x60, 0x1e, 0x5f, 0x51, 0x80, 0x56];
    assert_eq!(behind_unknown_jump(&one_byte, &long), View);
    let two_bytes = [0x61, 0x00, 0x1f, 0x5f, 0x51, 0x80, 0x56];
    assert_eq!(behind_unknown_jump(&two_bytes, &long), Nonpayable);
    // Without an unknown jump, a number is just a number: mstore(0, 0x1c); stop.
    let stored = [0x60, 0x1c, 0x5f, 0x52, 0x00];
    assert_eq!(behind_unknown_jump(&stored, &store), Pure);
}

#[test]
fn branches_that_cannot_be_taken_do_not_look_unexplored() {
    // Only one side of a constant condition runs: if (1) stop, else store.
    let constant = [0x60, 0x01, 0x60, 0x20, 0x57, 0x60, 0x01, 0x5f, 0x5b, 0x00];
    assert_eq!(padded_label(0, &constant), Pure);
    // `throw` in solc before 0.4.10: a jump to an invalid destination. The CFA reports it as
    // unresolved, hence `view` instead of `pure`, but nothing was left unexplored.
    for throw in [
        [0x60, 0x01, 0x5f, 0x57, 0x00].as_slice(),
        &[0x5f, 0x35, 0x5f, 0x57, 0x00],
    ] {
        assert_ne!(padded_label(0, throw), Nonpayable);
    }
    // Ends in an undefined opcode, or runs off the end of the code.
    assert_eq!(padded_label(0, &[0x0c]), Pure);
    assert_eq!(padded_label(0, &[0x5b]), Pure);
    // An endless loop has no exit to miss.
    assert_eq!(padded_label(0, &[0x5b, 0x60, 0x18, 0x56]), Pure);
}
