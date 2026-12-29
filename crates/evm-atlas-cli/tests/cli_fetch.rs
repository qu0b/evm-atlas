use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const EIP1967_IMPL_SLOT: &str =
    "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
const ZEPPELINOS_IMPL_SLOT: &str =
    "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3";
const EIP1967_BEACON_SLOT: &str =
    "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50";
const EIP1967_ADMIN_SLOT: &str =
    "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";
const ZEPPELINOS_ADMIN_SLOT: &str =
    "0x10d6a54a4754c8869d6886b5f5d7fbfa5b4522237ea5c60d11bc4e7a1ff9390b";
const IMPLEMENTATION_SELECTOR: &str = "0x5c60da1b";
const STANDARD_CODE: &str = "0x6080604052600080fd";

const SQLITE_QUERY_SCRIPT: &str = r#"
import json, sqlite3, sys
con = sqlite3.connect(sys.argv[1])
rows = con.execute(sys.argv[2]).fetchall()
con.close()
print(json.dumps(rows))
"#;

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "evm-atlas-cli-fetch-{}-{}-{}",
            std::process::id(),
            id,
            tag
        ));
        // Deterministically clear any stale directory left by an interrupted run.
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn db(&self) -> PathBuf {
        self.path.join("atlas.db")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// A way in which a node or what is in front of it fails for a moment.
#[derive(Clone, Copy, Debug)]
enum Fault {
    /// This status, with `Retry-After: 0`.
    Http(u16),
    Disconnect,
    /// A response that ends in the middle.
    CutOff,
    RpcCode(i64),
}

#[derive(Default)]
struct MockState {
    codes: HashMap<String, String>,
    storage: HashMap<(String, String), String>,
    call_results: HashMap<(String, String), String>,
    failing_calls: HashSet<(String, String)>,
    /// Calls made by a traced contract. `DATA` in their input is the calldata it received.
    traced_calls: HashMap<String, Vec<Value>>,
    unreadable_slots: HashSet<String>,
    method_errors: HashMap<String, String>,
    http_errors: HashMap<String, u16>,
    /// The first requests of each method fail.
    fault: Option<(Fault, usize)>,
    /// The only method with that fault, if set.
    fault_only_in: Option<&'static str>,
    /// Addresses whose code cannot be read.
    broken: HashSet<String>,
    /// Requests of each method, with those that failed.
    attempts: HashMap<String, usize>,
    eth_call_requests: Vec<(String, String)>,
    requests: Vec<(String, Value)>,
    request_count: usize,
    chain_id: u64,
    head: u64,
    /// A new block after every request, so that no two requests see the same head.
    head_moves: bool,
    tagged_blocks: HashMap<String, u64>,
    /// Sent as the answer to a method, whatever it is asked.
    fixed_results: HashMap<String, Value>,
}

impl MockState {
    fn new() -> Self {
        Self {
            chain_id: 1,
            head: 100,
            ..Self::default()
        }
    }

    fn on_chain(mut self, chain_id: u64) -> Self {
        self.chain_id = chain_id;
        self
    }

    fn with_moving_head(mut self) -> Self {
        self.head_moves = true;
        self
    }

    fn with_tagged_block(mut self, tag: &str, block: u64) -> Self {
        self.tagged_blocks.insert(tag.to_string(), block);
        self
    }

    fn with_fixed_result(mut self, method: &str, result: Value) -> Self {
        self.fixed_results.insert(method.to_string(), result);
        self
    }

    /// `None` for a tag that this node does not know the number of.
    fn block_number(&self, param: &str) -> Option<u64> {
        match param {
            "latest" => Some(self.head),
            tag => self.tagged_blocks.get(tag).copied().or_else(|| {
                let digits = tag.strip_prefix("0x")?;
                u64::from_str_radix(digits, 16).ok()
            }),
        }
    }

    fn with_code(mut self, addr: &str, code: &str) -> Self {
        self.codes
            .insert(addr.to_ascii_lowercase(), code.to_string());
        self
    }

    fn with_storage(mut self, addr: &str, slot: &str, value: &str) -> Self {
        self.storage.insert(
            (addr.to_ascii_lowercase(), slot.to_ascii_lowercase()),
            value.to_string(),
        );
        self
    }

    fn with_call_result(mut self, to: &str, data: &str, result: &str) -> Self {
        self.call_results.insert(
            (to.to_ascii_lowercase(), data.to_ascii_lowercase()),
            result.to_string(),
        );
        self
    }

    fn with_failing_call(mut self, to: &str, data: &str) -> Self {
        self.failing_calls
            .insert((to.to_ascii_lowercase(), data.to_ascii_lowercase()));
        self
    }

    fn with_traced_calls(mut self, addr: &str, calls: &[Value]) -> Self {
        self.traced_calls
            .insert(addr.to_ascii_lowercase(), calls.to_vec());
        self
    }

    fn with_unreadable_slot(mut self, slot: &str) -> Self {
        self.unreadable_slots.insert(slot.to_ascii_lowercase());
        self
    }

    fn with_method_error(mut self, method: &str, message: &str) -> Self {
        self.method_errors
            .insert(method.to_string(), message.to_string());
        self
    }

    fn with_fault(mut self, fault: Fault, times: usize) -> Self {
        self.fault = Some((fault, times));
        self
    }

    fn only_in(mut self, method: &'static str) -> Self {
        self.fault_only_in = Some(method);
        self
    }

    fn with_broken(mut self, addr: &str) -> Self {
        self.broken.insert(addr.to_ascii_lowercase());
        self
    }

    fn with_http_error(mut self, method: &str, status: u16) -> Self {
        self.http_errors.insert(method.to_string(), status);
        self
    }
}

struct MockRpc {
    url: String,
    state: Arc<Mutex<MockState>>,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockRpc {
    fn start(state: MockState) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock rpc listener");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let state = Arc::new(Mutex::new(state));
        let shutdown = Arc::new(AtomicBool::new(false));
        let thread_state = Arc::clone(&state);
        let thread_shutdown = Arc::clone(&shutdown);
        let handle = thread::spawn(move || {
            while !thread_shutdown.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = handle_connection(stream, &thread_state);
                    }
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            url,
            state,
            shutdown,
            handle: Some(handle),
        }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn eth_call_requests(&self) -> Vec<(String, String)> {
        self.state
            .lock()
            .expect("mock state lock")
            .eth_call_requests
            .clone()
    }

    fn attempts(&self, method: &str) -> usize {
        let state = self.state.lock().expect("mock state lock");
        state.attempts.get(method).copied().unwrap_or(0)
    }

    fn request_count(&self) -> usize {
        self.state.lock().expect("mock state lock").request_count
    }

    fn requests_for(&self, method: &str) -> Vec<Value> {
        self.state
            .lock()
            .expect("mock state lock")
            .requests
            .iter()
            .filter(|(m, _)| m == method)
            .map(|(_, params)| params.clone())
            .collect()
    }
}

impl Drop for MockRpc {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn handle_connection(mut stream: TcpStream, state: &Arc<Mutex<MockState>>) -> std::io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let headers = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let content_length = headers
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    let body_start = header_end;
    while buf.len() < body_start + content_length {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body_end = (body_start + content_length).min(buf.len());
    let request: Value = serde_json::from_slice(&buf[body_start..body_end]).unwrap_or(json!({}));
    let id = request.get("id").cloned().unwrap_or(json!(1));
    let method = request.get("method").and_then(Value::as_str).unwrap_or("");
    let params = request.get("params").cloned().unwrap_or(json!([]));
    let (http_error, fault) = {
        let mut guard = state.lock().expect("mock state lock");
        let attempts = guard.attempts.entry(method.to_string()).or_default();
        *attempts += 1;
        let attempts = *attempts;
        let applies = guard.fault_only_in.is_none_or(|only| only == method);
        let fault = guard
            .fault
            .filter(|(_, times)| applies && attempts <= *times);
        (guard.http_errors.get(method).copied(), fault)
    };
    if let Some((fault, _)) = fault {
        let response = match fault {
            Fault::Disconnect => return Ok(()),
            Fault::Http(status) => format!(
                "HTTP/1.1 {status} Busy\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
            Fault::CutOff => {
                "HTTP/1.1 200 OK\r\nContent-Length: 99\r\nConnection: close\r\n\r\n{\"id\""
                    .to_string()
            }
            Fault::RpcCode(code) => {
                let body =
                    format!(r#"{{"id":1,"error":{{"code":{code},"message":"limit exceeded"}}}}"#);
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            }
        };
        stream.write_all(response.as_bytes())?;
        return stream.flush();
    }
    if let Some(status) = http_error {
        let body =
            br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"mock http error"}}"#;
        let header = format!(
            "HTTP/1.1 {status} Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(header.as_bytes())?;
        stream.write_all(body)?;
        stream.flush()?;
        return Ok(());
    }
    let response = match dispatch(state, method, &params) {
        Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
        Err(message) => {
            json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": message}})
        }
    };
    let body = serde_json::to_vec(&response).expect("serialize mock response");
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(&body)?;
    stream.flush()?;
    Ok(())
}

fn param_str(params: &Value, idx: usize) -> String {
    params
        .get(idx)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

/// `BLOCK` in a code or a word stands for the number of the block that is asked for.
fn in_block(hex: &str, block: Option<u64>) -> String {
    hex.replace("BLOCK", &format!("{:08x}", block.unwrap_or(0)))
}

fn dispatch(state: &Arc<Mutex<MockState>>, method: &str, params: &Value) -> Result<Value, String> {
    let mut state = state
        .lock()
        .map_err(|_| "mock state poisoned".to_string())?;
    state.requests.push((method.to_string(), params.clone()));
    state.request_count += 1;
    if state.head_moves {
        state.head += 1;
    }
    if let Some(message) = state.method_errors.get(method).cloned() {
        return Err(message);
    }
    if let Some(result) = state.fixed_results.get(method) {
        return Ok(result.clone());
    }
    match method {
        "eth_chainId" => Ok(json!(format!("0x{:x}", state.chain_id))),
        "eth_blockNumber" => Ok(json!(format!("0x{:x}", state.head))),
        "eth_getBlockByNumber" => state
            .block_number(&param_str(params, 0))
            .map(|number| json!({"number": format!("0x{number:x}")}))
            .ok_or_else(|| "unknown block".to_string()),
        "eth_getCode" => {
            let addr = param_str(params, 0).to_ascii_lowercase();
            if state.broken.contains(&addr) {
                return Err(format!("no code for {addr}"));
            }
            let code = state
                .codes
                .get(&addr)
                .cloned()
                .unwrap_or_else(|| "0x".to_string());
            let block = state.block_number(&param_str(params, 1));
            Ok(json!(in_block(&code, block)))
        }
        "eth_getStorageAt" => {
            let addr = param_str(params, 0).to_ascii_lowercase();
            let slot = param_str(params, 1).to_ascii_lowercase();
            if state.unreadable_slots.contains(&slot) {
                return Err("state is not available".to_string());
            }
            let value = state
                .storage
                .get(&(addr, slot))
                .cloned()
                .unwrap_or_else(|| "0x0".to_string());
            let block = state.block_number(&param_str(params, 2));
            Ok(json!(in_block(&value, block)))
        }
        "eth_call" => {
            let tx = params.get(0).cloned().unwrap_or_else(|| json!({}));
            let to = tx
                .get("to")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            let data = tx
                .get("data")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            state.eth_call_requests.push((to.clone(), data.clone()));
            let key = (to, data);
            if state.failing_calls.contains(&key) {
                return Err("execution reverted".to_string());
            }
            let result = state
                .call_results
                .get(&key)
                .cloned()
                .unwrap_or_else(|| "0x".to_string());
            Ok(json!(result))
        }
        "debug_traceCall" if !state.traced_calls.is_empty() => {
            let field = |key: &str| params[0][key].as_str().unwrap_or("").to_ascii_lowercase();
            let (to, data) = (field("to"), field("data"));
            let mut calls = state.traced_calls.get(&to).cloned().unwrap_or_default();
            for call in &mut calls {
                let input = call["input"].as_str().unwrap_or("");
                call["input"] = json!(input.replace("DATA", &data));
            }
            Ok(json!({"type": "CALL", "to": to, "input": data, "calls": calls}))
        }
        _ => Err(format!("unsupported method {method}")),
    }
}

struct AddressRow {
    codehash: String,
    address: String,
    block_number: Option<i64>,
    proxy_impl_addr: Option<String>,
}

fn sqlite_query(db: &Path, sql: &str) -> Value {
    let output = Command::new("python3")
        .arg("-c")
        .arg(SQLITE_QUERY_SCRIPT)
        .arg(db)
        .arg(sql)
        .output()
        .expect("run python3 sqlite query");
    assert!(
        output.status.success(),
        "sqlite query failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("parse sqlite query json")
}

fn persisted_address(db: &Path, address: &str) -> Option<AddressRow> {
    let sql = format!(
        "SELECT codehash, address, block_number, proxy_impl_addr FROM addresses WHERE address = '{address}'"
    );
    let rows = sqlite_query(db, &sql);
    let row = rows.as_array()?.first()?.as_array()?;
    Some(AddressRow {
        codehash: row.first()?.as_str()?.to_string(),
        address: row.get(1)?.as_str()?.to_string(),
        block_number: row.get(2).and_then(Value::as_i64),
        proxy_impl_addr: row.get(3).and_then(Value::as_str).map(str::to_string),
    })
}

fn address_count(db: &Path) -> u64 {
    let rows = sqlite_query(db, "SELECT COUNT(*) FROM addresses");
    rows[0][0].as_u64().unwrap_or(u64::MAX)
}

fn run_fetch(rpc_url: &str, db: &Path, fetch_args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_evm-atlas"))
        .arg("fetch")
        .args(fetch_args)
        .arg("--rpc")
        .arg(rpc_url)
        .arg("--db")
        .arg(db)
        .output()
        .expect("run evm-atlas fetch")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}

fn pad_address(suffix: &str) -> String {
    format!("0x{:0>40}", suffix.to_ascii_lowercase())
}

fn word(suffix: &str) -> String {
    format!("0x{:0>64}", suffix.to_ascii_lowercase())
}

fn slot_bytecode(slot: &str) -> String {
    format!("0x7f{}f4", &slot[2..])
}

#[test]
fn fetch_contract_json_and_persists_to_sqlite() {
    let contract = pad_address("abcdef0123456789abcdef0123456789abcdef01");
    let mock = MockRpc::start(MockState::new().with_code(&contract, STANDARD_CODE));
    let dir = TempDir::new("standard");
    let db = dir.db();
    let mixed_input = format!("  0X{}  ", contract[2..].to_ascii_uppercase());

    let output = run_fetch(mock.url(), &db, &[&mixed_input, "--json"]);
    assert!(output.status.success(), "fetch failed: {}", stderr(&output));
    let analysis: Value = serde_json::from_str(&stdout(&output)).expect("valid json output");
    let bytes = evm_re::decode_hex_bytecode(STANDARD_CODE).expect("decode standard bytecode");
    let expected_codehash = evm_re::analyze_bytecode(&bytes).0.codehash;
    assert_eq!(analysis["codehash"], json!(expected_codehash));

    let row = persisted_address(&db, &contract).expect("persisted address row");
    assert_eq!(row.address, contract);
    assert_eq!(row.codehash, expected_codehash);
    assert_eq!(row.block_number, Some(100));
    assert_eq!(row.proxy_impl_addr, None);
}

#[test]
fn fetch_eoa_empty_code_is_skipped() {
    let eoa = pad_address("e0a");
    let mock = MockRpc::start(MockState::new());
    let dir = TempDir::new("eoa");
    let db = dir.db();

    let output = run_fetch(mock.url(), &db, &[&eoa, "--json"]);
    assert!(output.status.success(), "fetch failed: {}", stderr(&output));
    assert!(stdout(&output).is_empty());
    assert!(stderr(&output).contains("EOA or empty code"));
    assert!(persisted_address(&db, &eoa).is_none());
    assert_eq!(address_count(&db), 0);
}

#[test]
fn fetch_eip1967_implementation_proxy_slot() {
    let proxy = pad_address("1001");
    let implementation = pad_address("c0ffee01");
    let proxy_code = slot_bytecode(EIP1967_IMPL_SLOT);
    let mock = MockRpc::start(
        MockState::new()
            .with_code(&proxy, &proxy_code)
            // Short/unpadded storage word is right-aligned by the client.
            .with_storage(&proxy, EIP1967_IMPL_SLOT, "0xc0ffee01")
            // The implementation is a proxy itself. Only a beacon is asked for another address.
            .with_call_result(&implementation, IMPLEMENTATION_SELECTOR, &word("bad")),
    );
    let dir = TempDir::new("impl-proxy");
    let db = dir.db();

    let output = run_fetch(mock.url(), &db, &[&proxy]);
    assert!(output.status.success(), "fetch failed: {}", stderr(&output));
    assert!(stdout(&output).contains(&format!("impl={implementation}")));
    let row = persisted_address(&db, &proxy).expect("persisted proxy row");
    assert_eq!(row.proxy_impl_addr, Some(implementation.clone()));
    assert!(
        persisted_address(&db, &implementation).is_none(),
        "implementation should not be fetched without --follow-proxy"
    );
    assert!(mock.eth_call_requests().is_empty());
    assert_eq!(address_count(&db), 1);
}

#[test]
fn fetch_eip1967_beacon_proxy_resolves_implementation() {
    let proxy = pad_address("b001");
    let beacon = pad_address("beac");
    let implementation = pad_address("1a91e");
    let proxy_code = slot_bytecode(EIP1967_BEACON_SLOT);
    let mock = MockRpc::start(
        MockState::new()
            .with_code(&proxy, &proxy_code)
            .with_storage(&proxy, EIP1967_BEACON_SLOT, &word(&beacon[2..]))
            .with_call_result(
                &beacon,
                IMPLEMENTATION_SELECTOR,
                &word(&implementation[2..]),
            ),
    );
    let dir = TempDir::new("beacon-proxy");
    let db = dir.db();

    let output = run_fetch(mock.url(), &db, &[&proxy]);
    assert!(output.status.success(), "fetch failed: {}", stderr(&output));
    assert!(stdout(&output).contains(&format!("impl={implementation}")));
    let row = persisted_address(&db, &proxy).expect("persisted proxy row");
    assert_eq!(row.proxy_impl_addr, Some(implementation));
    assert_eq!(
        mock.eth_call_requests(),
        vec![(beacon, IMPLEMENTATION_SELECTOR.to_string())]
    );
}

#[test]
fn fetch_beacon_proxy_falls_back_to_beacon_on_call_failure() {
    let failed_proxy = pad_address("b002");
    let failed_beacon = pad_address("beac2");
    let zero_result_proxy = pad_address("b003");
    let zero_result_beacon = pad_address("beac3");
    let proxy_code = slot_bytecode(EIP1967_BEACON_SLOT);
    let mock = MockRpc::start(
        MockState::new()
            .with_code(&failed_proxy, &proxy_code)
            .with_storage(
                &failed_proxy,
                EIP1967_BEACON_SLOT,
                &word(&failed_beacon[2..]),
            )
            .with_failing_call(&failed_beacon, IMPLEMENTATION_SELECTOR)
            .with_code(&zero_result_proxy, &proxy_code)
            .with_storage(
                &zero_result_proxy,
                EIP1967_BEACON_SLOT,
                &word(&zero_result_beacon[2..]),
            )
            .with_call_result(&zero_result_beacon, IMPLEMENTATION_SELECTOR, &word("")),
    );
    let dir = TempDir::new("beacon-fallback");
    let db = dir.db();

    let output = run_fetch(mock.url(), &db, &[&failed_proxy, &zero_result_proxy]);
    assert!(output.status.success(), "fetch failed: {}", stderr(&output));
    let failed_row = persisted_address(&db, &failed_proxy).expect("failed beacon row");
    assert_eq!(failed_row.proxy_impl_addr, Some(failed_beacon));
    let zero_row = persisted_address(&db, &zero_result_proxy).expect("zero beacon row");
    assert_eq!(zero_row.proxy_impl_addr, Some(zero_result_beacon));
}

#[test]
fn fetch_follow_proxy_fetches_implementation_contract() {
    let proxy = pad_address("f0110");
    let implementation = pad_address("f0111");
    let proxy_code = slot_bytecode(EIP1967_IMPL_SLOT);
    let mock = MockRpc::start(
        MockState::new()
            .with_code(&proxy, &proxy_code)
            .with_storage(&proxy, EIP1967_IMPL_SLOT, &word(&implementation[2..]))
            .with_code(&implementation, STANDARD_CODE),
    );
    let dir = TempDir::new("follow-proxy");
    let db = dir.db();

    let output = run_fetch(mock.url(), &db, &[&proxy, "--follow-proxy"]);
    assert!(output.status.success(), "fetch failed: {}", stderr(&output));
    let proxy_row = persisted_address(&db, &proxy).expect("proxy row");
    assert_eq!(proxy_row.proxy_impl_addr, Some(implementation.clone()));

    let impl_bytes = evm_re::decode_hex_bytecode(STANDARD_CODE).expect("decode impl bytecode");
    let expected_impl_codehash = evm_re::analyze_bytecode(&impl_bytes).0.codehash;
    let impl_row = persisted_address(&db, &implementation).expect("implementation row");
    assert_eq!(impl_row.codehash, expected_impl_codehash);
    assert_eq!(impl_row.proxy_impl_addr, None);
    assert_eq!(address_count(&db), 2);
}

#[test]
fn fetch_invalid_address_fails_cleanly() {
    let mock = MockRpc::start(MockState::new());
    let dir = TempDir::new("invalid");
    let db = dir.db();
    let bad_addresses = [
        "0x1234",
        "0x11111111111111111111111111111111111111111",
        "0x111111111111111111111111111111111111111g",
        "not-an-address",
    ];

    for bad in bad_addresses {
        let output = run_fetch(mock.url(), &db, &[bad]);
        assert!(
            !output.status.success(),
            "expected failure for {bad:?}, stdout: {}",
            stdout(&output)
        );
        let err = stderr(&output);
        assert!(
            err.contains("invalid address"),
            "expected invalid address message for {bad:?}, got: {err}"
        );
    }
    assert_eq!(mock.request_count(), 0);
}

#[test]
fn fetch_follow_proxy_is_cycle_safe() {
    let self_proxy = pad_address("5e1f");
    let proxy_a = pad_address("a001");
    let proxy_b = pad_address("b001");
    let proxy_code = slot_bytecode(EIP1967_IMPL_SLOT);
    let mock = MockRpc::start(
        MockState::new()
            .with_code(&self_proxy, &proxy_code)
            .with_storage(&self_proxy, EIP1967_IMPL_SLOT, &word(&self_proxy[2..]))
            .with_code(&proxy_a, &proxy_code)
            .with_storage(&proxy_a, EIP1967_IMPL_SLOT, &word(&proxy_b[2..]))
            .with_code(&proxy_b, &proxy_code)
            .with_storage(&proxy_b, EIP1967_IMPL_SLOT, &word(&proxy_a[2..])),
    );
    let dir = TempDir::new("proxy-cycles");
    let db = dir.db();

    let output = run_fetch(mock.url(), &db, &[&self_proxy, &proxy_a, "--follow-proxy"]);
    assert!(output.status.success(), "fetch failed: {}", stderr(&output));
    // Requests are bounded: self-proxy is not re-fetched, and A -> B -> A terminates.
    assert_eq!(mock.requests_for("eth_getCode").len(), 3);
    assert_eq!(address_count(&db), 3);
    let self_row = persisted_address(&db, &self_proxy).expect("self proxy row");
    assert_eq!(self_row.proxy_impl_addr, Some(self_proxy.clone()));
    let a_row = persisted_address(&db, &proxy_a).expect("proxy a row");
    assert_eq!(a_row.proxy_impl_addr, Some(proxy_b.clone()));
    let b_row = persisted_address(&db, &proxy_b).expect("proxy b row");
    assert_eq!(b_row.proxy_impl_addr, Some(proxy_a.clone()));
}

/// The rest of the list goes on after a failure, and an address that failed may be in it again.
#[test]
fn an_implementation_that_failed_counts_for_everyone_who_needs_it() {
    let [first, second] = ["f0121", "f0122"].map(pad_address);
    let implementation = pad_address("f0123");
    let proxy_code = slot_bytecode(EIP1967_IMPL_SLOT);
    let word = word(&implementation[2..]);
    let mock = MockRpc::start(
        MockState::new()
            .with_code(&first, &proxy_code)
            .with_storage(&first, EIP1967_IMPL_SLOT, &word)
            .with_code(&second, &proxy_code)
            .with_storage(&second, EIP1967_IMPL_SLOT, &word)
            .with_broken(&implementation),
    );
    let dir = TempDir::new("failed-implementation");
    let lists = [
        [&first, &second, &implementation],
        [&implementation, &first, &second],
    ];
    for list in lists {
        let args = [&["--follow-proxy"][..], &list.map(String::as_str)].concat();
        let output = run_fetch(mock.url(), &dir.db(), &args);
        assert!(!output.status.success());
        let stderr = stderr(&output);
        assert!(stderr.contains("3 of 3 addresses failed"), "{stderr}");
        for addr in list {
            assert!(stderr.contains(&format!("error: {addr}: ")), "{stderr}");
        }
    }
    // The proxies are fine and stay, and only what is there is fetched once.
    assert_eq!(address_count(&dir.db()), 2);
}

/// Two clones of a proxy whose implementation fails: neither of them is complete, nor is the proxy.
#[test]
fn an_implementation_that_failed_counts_through_a_proxy_in_between() {
    let [first, second, proxy] = ["f0131", "f0132", "f0133"].map(pad_address);
    let implementation = pad_address("f0134");
    let mock = MockRpc::start(
        MockState::new()
            .with_code(&first, &clone_bytecode(&proxy))
            .with_code(&second, &clone_bytecode(&proxy))
            .with_code(&proxy, &slot_bytecode(EIP1967_IMPL_SLOT))
            .with_storage(&proxy, EIP1967_IMPL_SLOT, &word(&implementation[2..]))
            .with_broken(&implementation),
    );
    let dir = TempDir::new("failed-behind-a-proxy");
    for list in [[&first, &second, &proxy], [&proxy, &first, &second]] {
        let args = [&["--follow-proxy"][..], &list.map(String::as_str)].concat();
        let output = run_fetch(mock.url(), &dir.db(), &args);
        assert!(!output.status.success());
        let stderr = stderr(&output);
        assert!(stderr.contains("3 of 3 addresses failed"), "{stderr}");
        for addr in list {
            let named = format!("error: {addr}: implementation {implementation}: ");
            assert!(stderr.contains(&named), "{stderr}");
        }
    }
    assert_eq!(address_count(&dir.db()), 3);
}

#[test]
fn fetch_follow_proxy_respects_max_depth() {
    let addrs: Vec<String> = (0..7).map(|i| pad_address(&format!("d00{i}"))).collect();
    let proxy_code = slot_bytecode(EIP1967_IMPL_SLOT);
    let mut state = MockState::new();
    for i in 0..addrs.len() {
        state = state.with_code(&addrs[i], &proxy_code);
        if i + 1 < addrs.len() {
            state = state.with_storage(&addrs[i], EIP1967_IMPL_SLOT, &word(&addrs[i + 1][2..]));
        }
    }
    let mock = MockRpc::start(state);
    let dir = TempDir::new("follow-depth");
    let db = dir.db();

    let output = run_fetch(mock.url(), &db, &[&addrs[0], "--follow-proxy"]);
    assert!(output.status.success(), "fetch failed: {}", stderr(&output));
    assert_eq!(mock.requests_for("eth_getCode").len(), 5);
    assert_eq!(address_count(&db), 5);
    for addr in &addrs[..5] {
        assert!(persisted_address(&db, addr).is_some(), "expected {addr}");
    }
    for addr in &addrs[5..] {
        assert!(persisted_address(&db, addr).is_none(), "unexpected {addr}");
    }
}

#[test]
fn fetch_storage_word_edge_cases() {
    let packed_proxy = pad_address("51a1");
    let packed_impl = pad_address("c0ffee02");
    let zero_proxy = pad_address("51a2");
    let short_proxy = pad_address("51a3");
    let short_impl = pad_address("abc");
    let proxy_code = slot_bytecode(EIP1967_IMPL_SLOT);
    let mock = MockRpc::start(
        MockState::new()
            .with_code(&packed_proxy, &proxy_code)
            // Packed storage word with non-zero upper 12 bytes.
            .with_storage(
                &packed_proxy,
                EIP1967_IMPL_SLOT,
                &format!("0xdeadbeefcafebabe01234567{}", &packed_impl[2..]),
            )
            .with_code(&zero_proxy, &proxy_code)
            .with_storage(&zero_proxy, EIP1967_IMPL_SLOT, &word(""))
            .with_code(&short_proxy, &proxy_code)
            // Uppercase 0X prefix and odd-length right-aligned quantity.
            .with_storage(&short_proxy, EIP1967_IMPL_SLOT, "0XABC"),
    );
    let dir = TempDir::new("storage-edge-cases");
    let db = dir.db();

    let output = run_fetch(
        mock.url(),
        &db,
        &[&packed_proxy, &zero_proxy, &short_proxy, "--follow-proxy"],
    );
    assert!(output.status.success(), "fetch failed: {}", stderr(&output));
    let packed_row = persisted_address(&db, &packed_proxy).expect("packed row");
    assert_eq!(packed_row.proxy_impl_addr, Some(packed_impl));
    let zero_row = persisted_address(&db, &zero_proxy).expect("zero row");
    assert_eq!(zero_row.proxy_impl_addr, None);
    let short_row = persisted_address(&db, &short_proxy).expect("short row");
    assert_eq!(short_row.proxy_impl_addr, Some(short_impl));
    // Three roots plus two followed implementations; zero address is never fetched.
    assert_eq!(mock.requests_for("eth_getCode").len(), 5);
    assert_eq!(address_count(&db), 3);
}

/// An EIP-1167 clone of `target`.
fn clone_bytecode(target: &str) -> String {
    let target = &target[2..];
    format!("0x363d3d373d3d3d363d73{target}5af43d82803e903d91602b57fd5bf3")
}

#[test]
fn fetch_reads_the_implementation_of_a_clone_from_its_code() {
    let clone = pad_address("c10e1");
    let implementation = pad_address("c0ffee03");
    let mock = MockRpc::start(
        MockState::new()
            .with_code(&clone, &clone_bytecode(&implementation))
            .with_code(&implementation, STANDARD_CODE),
    );
    let dir = TempDir::new("clone");
    let db = dir.db();

    let output = run_fetch(mock.url(), &db, &[&clone, "--follow-proxy"]);
    assert!(output.status.success(), "fetch failed: {}", stderr(&output));
    let row = persisted_address(&db, &clone).expect("clone row");
    assert_eq!(row.proxy_impl_addr, Some(implementation.clone()));
    assert!(persisted_address(&db, &implementation).is_some());
    assert!(mock.requests_for("eth_getStorageAt").is_empty());
}

#[test]
fn fetch_zero_static_target_is_not_an_implementation() {
    let clone = pad_address("c10e");
    let zero_target = clone_bytecode(&pad_address("0"));
    let mock = MockRpc::start(MockState::new().with_code(&clone, &zero_target));
    let dir = TempDir::new("zero-clone");
    let db = dir.db();

    let output = run_fetch(mock.url(), &db, &[&clone, "--follow-proxy"]);
    assert!(output.status.success(), "fetch failed: {}", stderr(&output));
    let row = persisted_address(&db, &clone).expect("clone row");
    assert_eq!(row.proxy_impl_addr, None);
    assert_eq!(mock.requests_for("eth_getCode").len(), 1);
}

#[test]
fn fetch_beacon_malformed_return_falls_back_to_beacon() {
    let revert_proxy = pad_address("beac4");
    let revert_beacon = pad_address("beac5");
    let dirty_proxy = pad_address("beac6");
    let dirty_beacon = pad_address("beac7");
    let empty_proxy = pad_address("beac8");
    let empty_beacon = pad_address("beac9");
    let dirty_low = pad_address("dead1");
    let proxy_code = slot_bytecode(EIP1967_BEACON_SLOT);
    let revert_payload = format!("0x08c379a0{}", "0".repeat(64));
    let dirty_word = format!("0xdeadbeefcafebabe01234567{}", &dirty_low[2..]);
    let mock = MockRpc::start(
        MockState::new()
            .with_code(&revert_proxy, &proxy_code)
            .with_storage(
                &revert_proxy,
                EIP1967_BEACON_SLOT,
                &word(&revert_beacon[2..]),
            )
            .with_call_result(&revert_beacon, IMPLEMENTATION_SELECTOR, &revert_payload)
            .with_code(&dirty_proxy, &proxy_code)
            .with_storage(&dirty_proxy, EIP1967_BEACON_SLOT, &word(&dirty_beacon[2..]))
            .with_call_result(&dirty_beacon, IMPLEMENTATION_SELECTOR, &dirty_word)
            .with_code(&empty_proxy, &proxy_code)
            .with_storage(&empty_proxy, EIP1967_BEACON_SLOT, &word(&empty_beacon[2..])),
    );
    let dir = TempDir::new("beacon-malformed");
    let db = dir.db();

    let output = run_fetch(
        mock.url(),
        &db,
        &[&revert_proxy, &dirty_proxy, &empty_proxy],
    );
    assert!(output.status.success(), "fetch failed: {}", stderr(&output));
    assert_eq!(
        persisted_address(&db, &revert_proxy)
            .expect("revert row")
            .proxy_impl_addr,
        Some(revert_beacon)
    );
    assert_eq!(
        persisted_address(&db, &dirty_proxy)
            .expect("dirty row")
            .proxy_impl_addr,
        Some(dirty_beacon)
    );
    assert_eq!(
        persisted_address(&db, &empty_proxy)
            .expect("empty row")
            .proxy_impl_addr,
        Some(empty_beacon)
    );
    assert_eq!(mock.eth_call_requests().len(), 3);
}

#[test]
fn fetch_multiple_addresses_dedupes_and_emits_json_stream() {
    let first = pad_address("ab01");
    let second = pad_address("ab02");
    let mock = MockRpc::start(
        MockState::new()
            .with_code(&first, STANDARD_CODE)
            .with_code(&second, "0x6001600055"),
    );
    let dir = TempDir::new("multi-json");
    let db = dir.db();
    let mixed_first = format!(" 0X{} ", first[2..].to_ascii_uppercase());
    let bare_second = second[2..].to_ascii_uppercase();

    let output = run_fetch(
        mock.url(),
        &db,
        &[&mixed_first, &first, &bare_second, "--json"],
    );
    assert!(output.status.success(), "fetch failed: {}", stderr(&output));
    let out = stdout(&output);
    let values: Vec<Value> = serde_json::Deserializer::from_str(&out)
        .into_iter::<Value>()
        .map(|value| value.expect("valid JSON value in output stream"))
        .collect();
    assert_eq!(values.len(), 2);
    assert_eq!(mock.requests_for("eth_getCode").len(), 2);
    assert_eq!(address_count(&db), 2);
    assert!(persisted_address(&db, &first).is_some());
    assert!(persisted_address(&db, &second).is_some());
    assert!(persisted_address(&db, &first.to_ascii_uppercase()).is_none());
}

/// The output is a report, storing is the job: it goes on for the addresses that are left.
#[test]
fn fetch_stores_everything_when_nobody_reads_the_output() {
    let addresses = ["ab01", "ab02", "ab03"].map(pad_address);
    let state = addresses.iter().fold(MockState::new(), |state, address| {
        state.with_code(address, STANDARD_CODE)
    });
    let mock = MockRpc::start(state);
    for json in [&[][..], &["--json"]] {
        let dir = TempDir::new("closed-stdout");
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let output = Command::new(env!("CARGO_BIN_EXE_evm-atlas"))
            .arg("fetch")
            .args(&addresses)
            .args(json)
            .args(["--rpc", mock.url(), "--db"])
            .arg(dir.db())
            .stdout(writer)
            .stderr(std::process::Stdio::piped())
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", stderr(&output));
        assert_eq!(stderr(&output), "");
        assert_eq!(address_count(&dir.db()), 3);
    }
}

/// As after `evm-atlas fetch .. 2>&1 | head -n 1`: there is a note about the first address.
#[test]
fn fetch_goes_on_when_nobody_reads_its_notes() {
    let [empty, contract] = ["ab01", "ab02"].map(pad_address);
    let state = MockState::new()
        .with_code(&empty, "0x")
        .with_code(&contract, STANDARD_CODE);
    let mock = MockRpc::start(state);
    let dir = TempDir::new("closed-stderr");
    let closed = || {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        writer
    };
    let status = Command::new(env!("CARGO_BIN_EXE_evm-atlas"))
        .args(["fetch", &empty, &contract, "--rpc", mock.url(), "--db"])
        .arg(dir.db())
        .stdout(closed())
        .stderr(closed())
        .status()
        .unwrap();
    assert!(status.success(), "{status}");
    assert_eq!(address_count(&dir.db()), 1);
}

#[test]
fn fetch_of_an_older_block_keeps_the_newer_code_and_says_so() {
    let contract = pad_address("01de5");
    let dir = TempDir::new("older-block");
    let db = dir.db();
    let hash = |code: &str| {
        let bytes = evm_re::decode_hex_bytecode(code).expect("decode bytecode");
        evm_re::keccak256_hex(&bytes)
    };
    let (new_code, old_code) = (STANDARD_CODE, "0x600100");

    // The third fetch finds the newer code again, so there is nothing to say.
    for (code, block, note) in [
        (new_code, "200", false),
        (old_code, "100", true),
        (new_code, "150", false),
    ] {
        let mock = MockRpc::start(MockState::new().with_code(&contract, code));
        let output = run_fetch(mock.url(), &db, &[&contract, "--block", block]);
        assert!(output.status.success(), "fetch failed: {}", stderr(&output));
        assert_eq!(
            stderr(&output).contains("keeps the code of block 200"),
            note
        );
        assert_eq!(stderr(&output).contains(&hash(code)), note);
        let row = persisted_address(&db, &contract).expect("persisted address row");
        assert_eq!(row.codehash, hash(new_code));
        assert_eq!(row.block_number, Some(200));
    }
}

/// The same address has other code on another chain, whose blocks can have higher numbers.
#[test]
fn fetch_from_another_chain_does_not_touch_a_mainnet_catalog() {
    let contract = pad_address("c4a1");
    let mainnet = MockRpc::start(MockState::new().with_code(&contract, "0x600100"));
    let other = MockRpc::start(
        MockState::new()
            .on_chain(8453)
            .with_code(&contract, STANDARD_CODE),
    );
    let dir = TempDir::new("other-chain");
    let chain_of = |db: &Path| sqlite_query(db, "SELECT address, chain_id FROM addresses");

    let db = dir.db();
    let output = run_fetch(mainnet.url(), &db, &[&contract, "--block", "100"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let output = run_fetch(other.url(), &db, &[&contract, "--block", "200"]);
    assert_eq!(output.status.code(), Some(1));
    let err = stderr(&output);
    assert!(
        err.contains("contracts of chain 1, not of chain 8453"),
        "{err}"
    );
    assert!(other.requests_for("eth_getCode").is_empty());
    let row = persisted_address(&db, &contract).expect("persisted row");
    assert_eq!(row.codehash, codehash_of("0x600100"));
    assert_eq!(chain_of(&db), json!([[contract, 1]]));

    // Each chain has its own catalog, and one for another chain refuses mainnet as well.
    let db = dir.path.join("8453.db");
    let output = run_fetch(other.url(), &db, &[&contract]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(chain_of(&db), json!([[contract, 8453]]));
    let output = run_fetch(mainnet.url(), &db, &[&contract]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(chain_of(&db), json!([[contract, 8453]]));
}

#[test]
fn nothing_is_stored_if_the_chain_of_the_node_is_not_known() {
    let contract = pad_address("c4a2");
    let dir = TempDir::new("unknown-chain");
    let db = dir.db();
    let node = || MockState::new().with_code(&contract, STANDARD_CODE);
    let mut nodes = vec![node().with_method_error("eth_chainId", "not available")];
    for result in [
        json!(null),
        json!(1),
        json!(""),
        json!("0x"),
        json!("0x0"),
        json!("0xffffffffffffffff"),
        json!("0x10000000000000001"),
    ] {
        nodes.push(node().with_fixed_result("eth_chainId", result));
    }
    for node in nodes {
        let mock = MockRpc::start(node);
        let output = run_fetch(mock.url(), &db, &[&contract]);
        assert_eq!(output.status.code(), Some(1));
        assert!(stderr(&output).contains("chain"), "{}", stderr(&output));
        assert!(mock.requests_for("eth_getCode").is_empty());
    }
    let output = run_fetch(MockRpc::start(node()).url(), &db, &[&contract]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(address_count(&db), 1);
}

fn codehash_of(code: &str) -> String {
    evm_re::keccak256_hex(&evm_re::decode_hex_bytecode(code).expect("decode bytecode"))
}

/// Both contracts have other code in every block, and the proxy another implementation.
#[test]
fn fetch_records_the_block_that_the_code_and_the_implementation_are_from() {
    let proxy = pad_address("b10c1");
    let other = pad_address("b10c2");
    let proxy_code = format!("{}63BLOCK", slot_bytecode(EIP1967_IMPL_SLOT));
    let implementation = format!("0x{}beefBLOCK", "0".repeat(52));
    let node = || {
        MockState::new()
            .with_moving_head()
            .with_tagged_block("finalized", 40)
            .with_tagged_block("safe", 70)
            .with_tagged_block("earliest", 0)
            .with_code(&proxy, &proxy_code)
            .with_storage(&proxy, EIP1967_IMPL_SLOT, &implementation)
            .with_code(&other, "0x63BLOCK00")
    };
    let dir = TempDir::new("block-of-code");
    for (tag, expected) in [
        ("latest", None),
        ("finalized", Some(40)),
        ("safe", Some(70)),
        ("earliest", Some(0)),
        ("0x30", Some(48)),
    ] {
        let mock = MockRpc::start(node());
        let db = dir.path.join(format!("{tag}.db"));
        let output = run_fetch(mock.url(), &db, &[&proxy, &other, "--block", tag]);
        assert!(output.status.success(), "fetch failed: {}", stderr(&output));
        assert_eq!(stderr(&output), "", "{tag}");

        let row = |address: &str| persisted_address(&db, address).expect("persisted row");
        let block = |row: &AddressRow| {
            let block = row.block_number.expect("a block number");
            u64::try_from(block).expect("a valid block number")
        };
        let (proxy_row, other_row) = (row(&proxy), row(&other));
        let proxy_block = block(&proxy_row);
        assert_eq!(
            proxy_row.codehash,
            codehash_of(&in_block(&proxy_code, Some(proxy_block))),
            "{tag}: code of block {proxy_block}"
        );
        assert_eq!(
            proxy_row.proxy_impl_addr,
            Some(pad_address(&in_block("beefBLOCK", Some(proxy_block)))),
            "{tag}: implementation in block {proxy_block}"
        );
        let other_block = block(&other_row);
        assert_eq!(
            other_row.codehash,
            codehash_of(&in_block("0x63BLOCK00", Some(other_block))),
            "{tag}: code of block {other_block}"
        );
        match expected {
            Some(expected) => assert_eq!((proxy_block, other_block), (expected, expected)),
            // A long list takes many blocks, and nodes forget the state of old ones.
            None => assert!(other_block > proxy_block, "{proxy_block} {other_block}"),
        }
    }
}

#[test]
fn an_implementation_is_read_in_the_block_of_its_proxy() {
    let (proxy, target) = (pad_address("b10c3"), pad_address("b10c4"));
    let mock = MockRpc::start(
        MockState::new()
            .with_moving_head()
            .with_code(&proxy, &slot_bytecode(EIP1967_IMPL_SLOT))
            .with_storage(&proxy, EIP1967_IMPL_SLOT, &word(&target[2..]))
            .with_code(&target, "0x63BLOCK00"),
    );
    let dir = TempDir::new("block-of-implementation");
    let db = dir.db();
    let output = run_fetch(mock.url(), &db, &[&proxy, "--follow-proxy"]);
    assert!(output.status.success(), "fetch failed: {}", stderr(&output));
    let row = |address: &str| persisted_address(&db, address).expect("persisted row");
    let (proxy_row, target_row) = (row(&proxy), row(&target));
    assert_eq!(proxy_row.block_number, target_row.block_number);
    let block = target_row.block_number.map(|block| block as u64);
    assert_eq!(
        target_row.codehash,
        codehash_of(&in_block("0x63BLOCK00", block))
    );
}

#[test]
fn a_finalized_block_does_not_replace_newer_code() {
    let contract = pad_address("b10c5");
    let mock = MockRpc::start(
        MockState::new()
            .with_tagged_block("finalized", 40)
            .with_code(&contract, "0x63BLOCK00"),
    );
    let dir = TempDir::new("finalized-after-latest");
    let db = dir.db();
    for tag in ["latest", "finalized"] {
        let output = run_fetch(mock.url(), &db, &[&contract, "--block", tag]);
        assert!(output.status.success(), "fetch failed: {}", stderr(&output));
        let kept = stderr(&output).contains("keeps the code of block 100");
        assert_eq!(kept, tag == "finalized", "{}", stderr(&output));
        let row = persisted_address(&db, &contract).expect("persisted row");
        assert_eq!(row.block_number, Some(100));
        assert_eq!(
            row.codehash,
            codehash_of(&in_block("0x63BLOCK00", Some(100)))
        );
    }
}

/// Then the tag itself has to do, and the row says nothing about the block.
#[test]
fn a_block_without_a_known_number_is_stored_without_one() {
    let contract = pad_address("b10c6");
    let dir = TempDir::new("no-block-number");
    for (tag, failing) in [
        ("latest", Some("eth_blockNumber")),
        ("finalized", Some("eth_getBlockByNumber")),
        // The next block, which can still change.
        ("pending", None),
    ] {
        let mut node = MockState::new()
            .with_tagged_block("finalized", 40)
            .with_tagged_block("pending", 101)
            .with_code(&contract, STANDARD_CODE);
        if let Some(method) = failing {
            node = node.with_method_error(method, "not available");
        }
        let mock = MockRpc::start(node);
        let db = dir.path.join(format!("{tag}.db"));
        let output = run_fetch(mock.url(), &db, &[&contract, "--block", tag]);
        assert!(output.status.success(), "fetch failed: {}", stderr(&output));
        let err = stderr(&output);
        assert!(err.contains("without a block number"), "{tag}: {err}");
        assert_eq!(err.contains("not available"), failing.is_some(), "{err}");
        assert_eq!(mock.requests_for("eth_getCode")[0][1], json!(tag));
        let row = persisted_address(&db, &contract).expect("persisted row");
        assert_eq!(row.block_number, None);
    }
}

#[test]
fn an_answer_that_is_no_block_number_is_not_stored_as_one() {
    let contract = pad_address("b10c7");
    let dir = TempDir::new("malformed-block");
    let db = dir.db();
    let not_numbers = [
        json!(null),
        json!(100),
        json!(""),
        json!("0x"),
        json!("0xzz"),
        json!("0x10000000000000000"),
        json!([]),
        json!({}),
    ];
    for not_number in not_numbers {
        for (tag, method, result) in [
            ("latest", "eth_blockNumber", not_number.clone()),
            ("safe", "eth_getBlockByNumber", not_number.clone()),
            (
                "safe",
                "eth_getBlockByNumber",
                json!({ "number": not_number.clone() }),
            ),
        ] {
            let mock = MockRpc::start(
                MockState::new()
                    .with_fixed_result(method, result.clone())
                    .with_code(&contract, STANDARD_CODE),
            );
            let output = run_fetch(mock.url(), &db, &[&contract, "--block", tag]);
            let err = stderr(&output);
            assert!(output.status.success(), "{tag} {result}: {err}");
            assert!(err.contains("failed to look up block"), "{result}: {err}");
            assert_eq!(mock.requests_for("eth_getCode")[0][1], json!(tag));
            let row = persisted_address(&db, &contract).expect("persisted row");
            assert_eq!(row.block_number, None, "{tag} {result}");
        }
    }
}

#[test]
fn fetch_block_argument_numeric_hex_and_tags() {
    let contract = pad_address("b10c");
    let mock = MockRpc::start(MockState::new().with_code(&contract, STANDARD_CODE));
    let dir = TempDir::new("block-args");

    let cases = [
        ("12345", "0x3039", Some(12345i64)),
        ("0x3039", "0x3039", Some(12345i64)),
        ("finalized", "finalized", None),
        ("safe", "safe", None),
    ];
    for (idx, (arg, expected_tag, expected_num)) in cases.into_iter().enumerate() {
        let db = dir.path.join(format!("blocks-{idx}.db"));
        let output = run_fetch(mock.url(), &db, &[&contract, "--block", arg]);
        assert!(
            output.status.success(),
            "fetch failed for block {arg}: {}",
            stderr(&output)
        );
        let code_requests = mock.requests_for("eth_getCode");
        let last = code_requests.last().expect("eth_getCode request recorded");
        assert_eq!(last[0], json!(contract));
        assert_eq!(last[1], json!(expected_tag));
        let row = persisted_address(&db, &contract).expect("persisted row");
        assert_eq!(row.block_number, expected_num);
    }
    assert!(mock.requests_for("eth_blockNumber").is_empty());
}

#[test]
fn fetch_rpc_and_http_errors_fail_cleanly() {
    let contract = pad_address("e550");
    let dir = TempDir::new("rpc-errors");

    let rpc_error_mock = MockRpc::start(
        MockState::new()
            .with_code(&contract, STANDARD_CODE)
            .with_method_error("eth_getCode", "execution unavailable"),
    );
    let db = dir.path.join("rpc-error.db");
    let output = run_fetch(rpc_error_mock.url(), &db, &[&contract]);
    assert!(!output.status.success());
    let err = stderr(&output);
    assert!(err.contains("RPC error for eth_getCode"), "got: {err}");
    assert!(err.contains("execution unavailable"), "got: {err}");
    assert_eq!(address_count(&db), 0);

    let http_error_mock = MockRpc::start(
        MockState::new()
            .with_code(&contract, STANDARD_CODE)
            .with_http_error("eth_getCode", 500),
    );
    let db = dir.path.join("http-error.db");
    let output = run_fetch(http_error_mock.url(), &db, &[&contract]);
    assert!(!output.status.success());
    let err = stderr(&output);
    assert!(err.contains("HTTP error"), "got: {err}");
    assert_eq!(address_count(&db), 0);
}

/// Providers put the API key into the path of the URL, and people paste output into public issues.
#[test]
fn no_message_shows_the_url_of_the_node() {
    let dir = TempDir::new("secret-url");
    let contract = pad_address("5ec2");
    let fails_with = |url: &str, cause: &str| {
        let url = format!("{url}/v3/SECRET?key=SECRET");
        let output = run_fetch(&url, &dir.db(), &[&contract]);
        assert!(!output.status.success());
        let err = stderr(&output);
        assert!(err.contains(cause), "got: {err}");
        assert!(!err.contains("SECRET"), "got: {err}");
    };
    fails_with("http://127.0.0.1:1", "RPC request failed");
    fails_with("ftp://127.0.0.1", "URL scheme is not allowed");
    let refusing = MockRpc::start(MockState::new().with_http_error("eth_chainId", 401));
    fails_with(refusing.url(), "401");
    let web_page = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", web_page.local_addr().unwrap());
    let server = thread::spawn(move || {
        let (mut stream, _) = web_page.accept().unwrap();
        // One read may not be all of the request, and closing before it is read could reset it.
        stream.set_read_timeout(Some(Duration::from_millis(300)))?;
        while stream.read(&mut [0; 4096]).is_ok_and(|n| n > 0) {}
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n<ht>")
    });
    fails_with(&url, "invalid JSON");
    server.join().unwrap().unwrap();

    let help = Command::new(env!("CARGO_BIN_EXE_evm-atlas"))
        .args(["fetch", "--help"])
        .env("ETH_RPC_URL", "http://127.0.0.1:1/v3/SECRET")
        .output()
        .unwrap();
    let help = stdout(&help);
    assert!(help.contains("ETH_RPC_URL"), "got: {help}");
    assert!(!help.contains("SECRET"), "got: {help}");
}

#[test]
fn fetch_storage_rpc_error_is_nonfatal() {
    let proxy = pad_address("57e1");
    let proxy_code = slot_bytecode(EIP1967_IMPL_SLOT);
    let mock = MockRpc::start(
        MockState::new()
            .with_code(&proxy, &proxy_code)
            .with_method_error("eth_getStorageAt", "storage unavailable"),
    );
    let dir = TempDir::new("storage-error");
    let db = dir.db();

    let output = run_fetch(mock.url(), &db, &[&proxy]);
    assert!(output.status.success(), "fetch failed: {}", stderr(&output));
    let row = persisted_address(&db, &proxy).expect("proxy row");
    assert_eq!(row.proxy_impl_addr, None);
}

/// The proxy asks the first slot, and the second one only if that is empty. So what is in the second one
/// can be out of date, and `fetch` must not take it because it could not read the first.
#[test]
fn an_unreadable_slot_does_not_lead_to_an_older_implementation() {
    let (proxy, new, old) = (pad_address("57e2"), pad_address("aa"), pad_address("bb"));
    let code = [EIP1967_IMPL_SLOT, ZEPPELINOS_IMPL_SLOT]
        .map(slot_bytecode)
        .concat();
    let node = || {
        MockState::new()
            .with_code(&proxy, &code.replace("0x", ""))
            .with_code(&new, "6001")
            .with_code(&old, "6002")
            .with_storage(&proxy, EIP1967_IMPL_SLOT, &word(&new[2..]))
            .with_storage(&proxy, ZEPPELINOS_IMPL_SLOT, &word(&old[2..]))
    };
    let dir = TempDir::new("unreadable-slot");
    let implementation = |db: &Path| persisted_address(db, &proxy).unwrap().proxy_impl_addr;

    let failing = MockRpc::start(node().with_unreadable_slot(EIP1967_IMPL_SLOT));
    let output = run_fetch(failing.url(), &dir.db(), &[&proxy, "--follow-proxy"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(implementation(&dir.db()), None);
    assert_eq!(address_count(&dir.db()), 1);
    let said = stderr(&output);
    assert!(said.contains("failed to read slot"), "{said}");
    assert!(said.contains("state is not available"), "{said}");

    // Nor does it replace what the catalog knows.
    let forwarded = traced("DELEGATECALL", &proxy, &new, "DATA");
    let working = MockRpc::start(node().with_traced_calls(&proxy, &[forwarded]));
    let output = run_fetch(working.url(), &dir.db(), &[&proxy]);
    assert_eq!(stderr(&output), "");
    assert_eq!(implementation(&dir.db()), Some(new.clone()));
    run_fetch(failing.url(), &dir.db(), &[&proxy]);
    assert_eq!(implementation(&dir.db()), Some(new));
}

/// A beacon that reverts or returns nothing names no implementation. One that was not asked may.
#[test]
fn a_beacon_that_could_not_be_asked_is_not_the_implementation() {
    let (proxy, beacon) = (pad_address("b010"), pad_address("beac10"));
    let stored = |message: &str| {
        let mock = MockRpc::start(
            MockState::new()
                .with_code(&proxy, &slot_bytecode(EIP1967_BEACON_SLOT))
                .with_storage(&proxy, EIP1967_BEACON_SLOT, &word(&beacon[2..]))
                .with_method_error("eth_call", message),
        );
        let dir = TempDir::new("silent-beacon");
        let output = run_fetch(mock.url(), &dir.db(), &[&proxy]);
        assert!(output.status.success(), "{}", stderr(&output));
        let row = persisted_address(&dir.db(), &proxy).unwrap();
        (
            row.proxy_impl_addr,
            stderr(&output).contains("failed to ask the beacon"),
        )
    };
    for refusal in ["execution reverted", "Execution reverted: no such function"] {
        assert_eq!(stored(refusal), (Some(beacon.clone()), false), "{refusal}");
    }
    for failure in ["header not found", "missing trie node"] {
        assert_eq!(stored(failure), (None, true), "{failure}");
    }
}

#[test]
fn fetch_ignores_admin_slot_as_implementation() {
    for (tag, slot) in [
        ("admin-slot", EIP1967_ADMIN_SLOT),
        ("zeppelinos-admin-slot", ZEPPELINOS_ADMIN_SLOT),
    ] {
        let proxy = pad_address("ad01");
        let admin = pad_address("ad11");
        let mock = MockRpc::start(
            MockState::new()
                .with_code(&proxy, &slot_bytecode(slot))
                .with_storage(&proxy, slot, &word(&admin[2..]))
                .with_code(&admin, STANDARD_CODE),
        );
        let dir = TempDir::new(tag);
        let db = dir.db();

        let output = run_fetch(mock.url(), &db, &[&proxy, "--follow-proxy"]);
        assert!(output.status.success(), "fetch failed: {}", stderr(&output));
        let row = persisted_address(&db, &proxy).expect("proxy row");
        assert_eq!(row.proxy_impl_addr, None, "{tag}");
        assert!(persisted_address(&db, &admin).is_none());
        assert_eq!(mock.requests_for("eth_getCode").len(), 1);
        assert!(mock.requests_for("eth_getStorageAt").is_empty(), "{tag}");
    }
}

/// Forwards every call to the address in slot 9, which starts at the second byte of the word.
const PACKED_SLOT_PROXY: &str = "0x365f5f375f5f365f60095460081c5af43d5f5f3e3d5ff3";

fn traced(kind: &str, from: &str, to: &str, input: &str) -> Value {
    json!({"type": kind, "from": from, "to": to, "input": input})
}

/// Fetch one contract, and return the recorded implementation and what was printed as a warning.
fn fetch_implementation(mock: &MockRpc, tag: &str, proxy: &str) -> (Option<String>, String) {
    let dir = TempDir::new(tag);
    let db = dir.db();
    let output = run_fetch(mock.url(), &db, &[proxy, "--block", "100"]);
    assert!(output.status.success(), "fetch failed: {}", stderr(&output));
    let row = persisted_address(&db, proxy).expect("proxy row");
    (row.proxy_impl_addr, stderr(&output))
}

#[test]
fn fetch_asks_the_node_where_a_proxy_without_a_known_slot_forwards() {
    let proxy = pad_address("7ace1");
    let registry = pad_address("7ace2");
    let implementation = pad_address("7ace3");
    for (tag, input) in [
        ("trace", "DATA"),
        (
            "trace-appended",
            "DATA00000000000000000000000000000000000000ff0014",
        ),
    ] {
        let mock = MockRpc::start(
            MockState::new()
                .with_code(&proxy, PACKED_SLOT_PROXY)
                .with_traced_calls(
                    &proxy,
                    &[
                        traced("STATICCALL", &proxy, &registry, "0xbf40fac1"),
                        traced("DELEGATECALL", &proxy, &implementation, input),
                    ],
                ),
        );
        let (found, warnings) = fetch_implementation(&mock, tag, &proxy);
        assert_eq!(found.as_ref(), Some(&implementation), "{tag}");
        assert_eq!(warnings, "");
        let requests = mock.requests_for("debug_traceCall");
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0][1], "0x64", "same block as the code");
        assert_eq!(requests[0][2]["tracer"], "callTracer");
    }
}

#[test]
fn fetch_takes_no_other_call_for_a_forwarded_one() {
    let proxy = pad_address("7ace4");
    let other = pad_address("7ace5");
    let library = pad_address("7ace6");
    let mock = MockRpc::start(
        MockState::new()
            .with_code(&proxy, PACKED_SLOT_PROXY)
            .with_traced_calls(
                &proxy,
                &[
                    traced("DELEGATECALL", &proxy, &library, "0x5266c492"),
                    traced("CALL", &proxy, &other, "DATA"),
                    traced("STATICCALL", &proxy, &other, "DATA"),
                    traced("CALLCODE", &proxy, &other, "DATA"),
                    traced("DELEGATECALL", &other, &library, "DATA"),
                ],
            ),
    );
    let (found, warnings) = fetch_implementation(&mock, "trace-negative", &proxy);
    assert_eq!(found, None);
    assert_eq!(warnings, "", "the node answered, so nothing is unknown");
}

/// Seen on mainnet: the implementation calls itself until the gas runs out.
#[test]
fn fetch_reads_a_trace_of_any_depth() {
    let proxy = pad_address("7acef");
    let implementation = pad_address("7acf0");
    let mut nested = json!([]);
    for _ in 0..500 {
        nested = json!([{"type": "CALL", "calls": nested}]);
    }
    let mut call = traced("DELEGATECALL", &proxy, &implementation, "DATA");
    call["calls"] = nested;
    let mock = MockRpc::start(
        MockState::new()
            .with_code(&proxy, PACKED_SLOT_PROXY)
            .with_traced_calls(&proxy, &[call]),
    );
    let (found, warnings) = fetch_implementation(&mock, "trace-deep", &proxy);
    assert_eq!(found, Some(implementation));
    assert_eq!(warnings, "");
}

#[test]
fn fetch_traces_only_when_storage_gives_no_answer() {
    let plain = pad_address("7ace7");
    let proxy = pad_address("7ace8");
    let implementation = pad_address("7ace9");
    let wrong = traced("DELEGATECALL", &proxy, &pad_address("bad"), "DATA");
    let mock = MockRpc::start(
        MockState::new()
            .with_code(&plain, STANDARD_CODE)
            .with_code(&proxy, &slot_bytecode(EIP1967_IMPL_SLOT))
            .with_storage(&proxy, EIP1967_IMPL_SLOT, &word(&implementation[2..]))
            .with_traced_calls(&proxy, &[wrong]),
    );
    assert_eq!(fetch_implementation(&mock, "no-proxy", &plain).0, None);
    assert_eq!(
        fetch_implementation(&mock, "known-slot", &proxy).0,
        Some(implementation)
    );
    assert!(mock.requests_for("debug_traceCall").is_empty());
}

/// Seen on mainnet: a proxy with one implementation for its admin and another for everybody else.
#[test]
fn fetch_asks_the_node_if_two_slots_name_an_implementation() {
    let (proxy, first, second) = (
        pad_address("2511"),
        pad_address("2512"),
        pad_address("2513"),
    );
    let code = [EIP1967_IMPL_SLOT, ZEPPELINOS_IMPL_SLOT]
        .map(slot_bytecode)
        .concat();
    let node = |other: &str| {
        MockState::new()
            .with_code(&proxy, &code.replace("0x", ""))
            .with_storage(&proxy, EIP1967_IMPL_SLOT, &word(&first[2..]))
            .with_storage(&proxy, ZEPPELINOS_IMPL_SLOT, &word(&other[2..]))
    };
    let forwards_to = |target: &str| traced("DELEGATECALL", &proxy, target, "DATA");

    // The one that gets the call, whichever slot it is in.
    for target in [&first, &second] {
        let mock = MockRpc::start(node(&second).with_traced_calls(&proxy, &[forwards_to(target)]));
        let (found, warnings) = fetch_implementation(&mock, "two-slots", &proxy);
        assert_eq!(found.as_ref(), Some(target));
        assert_eq!(warnings, "");
    }
    // Neither, if the proxy stops this call. The first one is as good an answer as before then.
    let library = traced("DELEGATECALL", &proxy, &pad_address("bad"), "0x5266c492");
    let mock = MockRpc::start(node(&second).with_traced_calls(&proxy, &[library]));
    let answer = fetch_implementation(&mock, "two-slots-stopped", &proxy);
    assert_eq!(answer, (Some(first.clone()), String::new()));

    // A node that cannot trace.
    let mock = MockRpc::start(node(&second));
    let (found, warnings) = fetch_implementation(&mock, "two-slots-no-trace", &proxy);
    assert_eq!(found.as_ref(), Some(&first));
    assert!(warnings.contains("more than one"), "{warnings}");
    // A slot that cannot be read may have another one.
    let unread = || node(&second).with_unreadable_slot(ZEPPELINOS_IMPL_SLOT);
    let mock = MockRpc::start(unread().with_traced_calls(&proxy, &[forwards_to(&second)]));
    let (found, warnings) = fetch_implementation(&mock, "second-unread", &proxy);
    assert_eq!(found.as_ref(), Some(&second));
    assert!(warnings.contains("failed to read slot"), "{warnings}");

    // Twice the same address leaves nothing to ask.
    let mock = MockRpc::start(node(&first));
    let answer = fetch_implementation(&mock, "two-slots-same", &proxy);
    assert_eq!(answer, (Some(first.clone()), String::new()));
    assert!(mock.requests_for("debug_traceCall").is_empty());
}

#[test]
fn fetch_reports_an_implementation_that_it_could_not_find() {
    let proxy = pad_address("7acea");
    let mock = MockRpc::start(MockState::new().with_code(&proxy, PACKED_SLOT_PROXY));
    let (found, warnings) = fetch_implementation(&mock, "trace-unsupported", &proxy);
    assert_eq!(found, None);
    assert!(warnings.contains(&proxy), "{warnings}");
    assert!(warnings.contains("implementation not found"), "{warnings}");
    assert!(warnings.contains("unsupported method"), "{warnings}");
}

#[test]
fn fetch_finds_the_implementation_when_storage_or_beacon_give_none() {
    let proxy = pad_address("7aceb");
    let beacon = pad_address("7acec");
    let implementation = pad_address("7aced");
    let state = |slot: &str| {
        // Reads the slot and forwards every call to the address in it.
        let code = format!("0x365f5f375f5f365f7f{}545af43d5f5f3e3d5ff3", &slot[2..]);
        MockState::new().with_code(&proxy, &code).with_traced_calls(
            &proxy,
            &[traced("DELEGATECALL", &proxy, &implementation, "DATA")],
        )
    };
    let mock = MockRpc::start(
        state(EIP1967_IMPL_SLOT).with_method_error("eth_getStorageAt", "storage unavailable"),
    );
    let (found, warnings) = fetch_implementation(&mock, "trace-storage-error", &proxy);
    assert_eq!(found.as_ref(), Some(&implementation));
    assert!(warnings.contains("storage unavailable"), "{warnings}");

    let mock = MockRpc::start(
        state(EIP1967_BEACON_SLOT)
            .with_storage(&proxy, EIP1967_BEACON_SLOT, &word(&beacon[2..]))
            .with_failing_call(&beacon, IMPLEMENTATION_SELECTOR),
    );
    let (found, _) = fetch_implementation(&mock, "trace-beacon", &proxy);
    assert_eq!(found, Some(implementation));
}

#[test]
fn a_request_that_fails_for_a_moment_is_sent_again() {
    let proxy = pad_address("a11");
    let implementation = pad_address("b22");
    thread::scope(|scope| {
        for fault in [
            Fault::Http(429),
            Fault::Http(502),
            Fault::Http(503),
            Fault::Http(504),
            Fault::Disconnect,
            Fault::CutOff,
            Fault::RpcCode(-32005),
            Fault::RpcCode(429),
        ] {
            let (proxy, implementation) = (&proxy, &implementation);
            scope.spawn(move || {
                let mock = MockRpc::start(
                    MockState::new()
                        .with_code(proxy, &slot_bytecode(EIP1967_IMPL_SLOT))
                        .with_storage(proxy, EIP1967_IMPL_SLOT, &word(&implementation[2..]))
                        .with_fault(fault, 1),
                );
                let dir = TempDir::new(&format!("fault-{fault:?}"));
                let output = run_fetch(mock.url(), &dir.db(), &[proxy]);
                let err = stderr(&output);
                assert!(output.status.success(), "{fault:?}: {err}");
                assert_eq!(err, "", "{fault:?}");
                let row = persisted_address(&dir.db(), proxy).expect("proxy row");
                assert_eq!(row.block_number, Some(100), "{fault:?}");
                assert_eq!(
                    row.proxy_impl_addr.as_ref(),
                    Some(implementation),
                    "{fault:?}"
                );
                for method in [
                    "eth_chainId",
                    "eth_blockNumber",
                    "eth_getCode",
                    "eth_getStorageAt",
                ] {
                    assert_eq!(mock.attempts(method), 2, "{fault:?} {method}");
                }
            });
        }
    });
}

#[test]
fn a_request_is_not_sent_again_without_a_reason_or_without_end() {
    let contract = pad_address("c33");
    for (fault, attempts) in [
        (Fault::Http(503), 5),
        (Fault::Http(400), 1),
        (Fault::Http(401), 1),
        (Fault::Http(500), 1),
        (Fault::RpcCode(-32000), 1),
        (Fault::RpcCode(-32602), 1),
    ] {
        for method in ["eth_chainId", "eth_getCode"] {
            let mock = MockRpc::start(
                MockState::new()
                    .with_code(&contract, STANDARD_CODE)
                    .with_fault(fault, usize::MAX)
                    .only_in(method),
            );
            let dir = TempDir::new(&format!("no-retry-{fault:?}-{method}"));
            let output = run_fetch(mock.url(), &dir.db(), &["--block", "7", &contract]);
            assert!(!output.status.success(), "{fault:?} {method}");
            assert_eq!(mock.attempts(method), attempts, "{fault:?} {method}");
            // Without the chain, no catalog is created either.
            assert_eq!(dir.db().exists(), method == "eth_getCode", "{fault:?}");
            if dir.db().exists() {
                assert_eq!(address_count(&dir.db()), 0, "{fault:?}");
            }
        }
    }
}

#[test]
fn one_failure_does_not_end_the_list() {
    let addr = |n: usize| pad_address(&format!("d{n:02}"));
    let args: Vec<String> = (0..16).map(addr).collect();
    let fetch = |broken: &[usize]| {
        let mut state = MockState::new();
        for addr in &args {
            state = state.with_code(addr, STANDARD_CODE);
        }
        for &n in broken {
            state = state.with_broken(&args[n]);
        }
        let mock = MockRpc::start(state);
        let dir = TempDir::new(&format!("list-{}", broken.len()));
        let mut list: Vec<&str> = args.iter().map(String::as_str).collect();
        list.extend(["--block", "7"]);
        let output = run_fetch(mock.url(), &dir.db(), &list);
        let stored: Vec<usize> = (0..args.len())
            .filter(|&n| persisted_address(&dir.db(), &args[n]).is_some())
            .collect();
        (output, stored, mock.attempts("eth_getCode"))
    };

    // Four in a row twice, and the last one.
    let broken = [1, 2, 3, 4, 6, 7, 8, 9, 15];
    let (output, stored, requests) = fetch(&broken);
    let err = stderr(&output);
    assert!(!output.status.success());
    assert_eq!(stored, [0, 5, 10, 11, 12, 13, 14]);
    assert_eq!(requests, 16);
    assert!(err.contains("9 of 16 addresses failed"), "got: {err}");
    for n in 0..args.len() {
        let named = err.contains(&format!("error: {}: RPC error for eth_getCode", args[n]));
        assert_eq!(named, broken.contains(&n), "{n}: {err}");
    }

    // Five in a row: the node is gone, and asking it for the rest takes hours.
    let (output, stored, requests) = fetch(&[2, 3, 4, 5, 6]);
    let err = stderr(&output);
    assert!(!output.status.success());
    assert_eq!(stored, [0, 1]);
    assert_eq!(requests, 7);
    assert!(
        err.contains(&format!("was not tried, from {} on", args[7])),
        "got: {err}"
    );
}

/// The first chain ends at the limit, so it says nothing about what is behind the proxies in it.
#[test]
fn a_proxy_within_a_long_chain_is_followed_on_its_own() {
    let chain: Vec<String> = (0..8).map(|n| pad_address(&format!("c4a1{n}"))).collect();
    let mut state = MockState::new().with_code(&chain[7], STANDARD_CODE);
    for pair in chain.windows(2) {
        state = state.with_code(&pair[0], &clone_bytecode(&pair[1]));
    }
    let mock = MockRpc::start(state);
    let dir = TempDir::new("long-chain");
    let args = ["--follow-proxy", &chain[0], &chain[4]];
    let output = run_fetch(mock.url(), &dir.db(), &args);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(address_count(&dir.db()), 8);
}

/// Clones of one contract often lie next to each other in a list, and the node answers for each of them.
#[test]
fn clones_of_an_implementation_that_fails_do_not_end_the_list() {
    let implementation = pad_address("f0200");
    let clones: Vec<String> = (1..=7).map(|n| pad_address(&format!("f021{n}"))).collect();
    let broken: Vec<String> = (1..=4).map(|n| pad_address(&format!("f022{n}"))).collect();
    let [other, last] = ["f0231", "f0232"].map(pad_address);
    let mut state = MockState::new().with_broken(&implementation);
    for clone in &clones {
        state = state.with_code(clone, &clone_bytecode(&implementation));
    }
    for addr in &broken {
        state = state.with_broken(addr);
    }
    let state = state.with_code(&other, STANDARD_CODE);
    let mock = MockRpc::start(state.with_code(&last, STANDARD_CODE));
    let fetch = |list: Vec<&String>| {
        let dir = TempDir::new(&format!("failed-clones-{}", list.len()));
        let args: Vec<&str> = std::iter::once("--follow-proxy")
            .chain(list.into_iter().map(String::as_str))
            .collect();
        let output = run_fetch(mock.url(), &dir.db(), &args);
        assert!(!output.status.success());
        (stderr(&output), address_count(&dir.db()))
    };

    let (err, stored) = fetch(clones.iter().chain([&other]).collect());
    assert!(err.contains("7 of 8 addresses failed"), "{err}");
    assert_eq!(stored, 8);

    // The first of five failures in a row can be an implementation, too.
    let gone = clones[..1].iter().chain(&broken).chain([&last]);
    let (err, stored) = fetch(gone.collect());
    assert!(err.contains(&format!("from {last} on")), "{err}");
    assert_eq!(stored, 1);
}

#[test]
fn an_implementation_that_fails_is_named_and_does_not_end_the_list() {
    let (proxy, implementation) = (pad_address("e44"), pad_address("e55"));
    let other = pad_address("e66");
    let mock = MockRpc::start(
        MockState::new()
            .with_code(&proxy, &slot_bytecode(EIP1967_IMPL_SLOT))
            .with_storage(&proxy, EIP1967_IMPL_SLOT, &word(&implementation[2..]))
            .with_broken(&implementation)
            .with_code(&other, STANDARD_CODE),
    );
    let dir = TempDir::new("broken-implementation");
    let output = run_fetch(mock.url(), &dir.db(), &["--follow-proxy", &proxy, &other]);
    let err = stderr(&output);
    assert!(!output.status.success());
    let expected = format!("error: {proxy}: implementation {implementation}: RPC error");
    assert!(err.contains(&expected), "got: {err}");
    let row = persisted_address(&dir.db(), &proxy).expect("proxy row");
    assert_eq!(row.proxy_impl_addr, Some(implementation));
    assert!(persisted_address(&dir.db(), &other).is_some());
}

#[test]
fn messages_do_not_show_the_url() {
    let contract = pad_address("f77");
    for fault in [Fault::Http(401), Fault::Http(503)] {
        for method in ["eth_chainId", "eth_getCode"] {
            let state = MockState::new().with_fault(fault, usize::MAX);
            let mock = MockRpc::start(state.only_in(method));
            let dir = TempDir::new(&format!("secret-{fault:?}-{method}"));
            let url = format!("{}/v3/SECRET", mock.url());
            let output = run_fetch(&url, &dir.db(), &[&contract]);
            let err = stderr(&output);
            assert!(!output.status.success());
            assert!(err.contains("RPC returned HTTP error"), "got: {err}");
            assert!(!err.contains("SECRET"), "got: {err}");
        }
    }
    let dir = TempDir::new("secret-scheme");
    let output = run_fetch("nohttp://SECRET", &dir.db(), &[&contract]);
    let err = stderr(&output);
    assert!(err.contains("RPC request failed"), "got: {err}");
    assert!(!err.contains("SECRET"), "got: {err}");
}
