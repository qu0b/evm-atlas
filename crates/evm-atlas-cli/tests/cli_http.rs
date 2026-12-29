//! What a node or a web server can do to the commands that read from it.
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::mpsc::{Receiver, channel};

const ADDRESS: &str = "0x1111111111111111111111111111111111111111";
const LIMIT: usize = 16 << 20;

/// A request as the server saw it: the lines of the header, and the body.
type Request = (Vec<String>, Vec<u8>);

/// Answer every request with the header lines and the body that `answer` returns. The thread ends
/// with the test.
fn serve(
    answer: impl Fn(&Request) -> (String, Vec<u8>) + Send + 'static,
) -> (String, Receiver<Request>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (seen, requests) = channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let head: Vec<String> = reader
                .by_ref()
                .lines()
                .map(|line| line.unwrap().to_ascii_lowercase())
                .take_while(|line| !line.is_empty())
                .collect();
            let length = head
                .iter()
                .find_map(|line| line.strip_prefix("content-length: "))
                .map_or(0, |n| n.parse().unwrap());
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            let request = (head, body);
            let (head, body) = answer(&request);
            let head = format!(
                "HTTP/1.1 {head}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            // Before the answer: the command may end as soon as it has that, and the test looks here then.
            let _ = seen.send(request);
            // The client hangs up in the middle of an answer that is too large.
            let _ = stream
                .write_all(head.as_bytes())
                .and_then(|()| stream.write_all(&body));
        }
    });
    (url, requests)
}

/// A node with one contract. `change` can replace the answer to a method.
fn serve_node(
    change: impl Fn(&str) -> Option<Vec<u8>> + Send + 'static,
) -> (String, Receiver<Request>) {
    serve(move |(_, body)| {
        let request: Value = serde_json::from_slice(body).unwrap();
        let method = request["method"].as_str().unwrap();
        let answer = change(method).unwrap_or_else(|| {
            let result = match method {
                "eth_getCode" => "0x6080604052600080fd",
                _ => "0x1",
            };
            json!({"jsonrpc": "2.0", "id": 1, "result": result})
                .to_string()
                .into_bytes()
        });
        ("200 OK".to_string(), answer)
    })
}

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_evm-atlas"))
        .args(args)
        .env("NO_PROXY", "127.0.0.1")
        .output()
        .unwrap()
}

fn fetch(tag: &str, url: &str) -> Output {
    let db: PathBuf = std::env::temp_dir().join(format!(
        "evm-atlas-cli-http-{}-{tag}.db",
        std::process::id()
    ));
    let output = cli(&["fetch", "--rpc", url, "--db", db.to_str().unwrap(), ADDRESS]);
    for end in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{end}", db.display()));
    }
    output
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

/// The URL of a node has an API key in its path, and a signed URL opens a private object.
#[test]
fn a_redirect_does_not_give_the_first_url_to_the_other_server() {
    let redirect_to = |url: String| {
        serve(move |_| {
            let head = format!("307 Temporary Redirect\r\nLocation: {url}/moved");
            (head, Vec::new())
        })
    };
    let (node, node_requests) = serve_node(|_| None);
    let (first, _) = redirect_to(node);
    let output = fetch("redirect", &format!("{first}/v3/SECRET?key=SECRET"));
    assert!(output.status.success(), "{}", stderr(&output));

    let (files, file_requests) = serve(|_| ("200 OK".to_string(), b"{}".to_vec()));
    let (first, _) = redirect_to(files);
    let output = cli(&[
        "progress",
        "show",
        "--url",
        &format!("{first}/p?sig=SECRET"),
    ]);
    assert!(stderr(&output).contains("invalid ProgressReport"));

    for requests in [node_requests, file_requests] {
        let heads: Vec<_> = requests
            .try_iter()
            .map(|(head, _)| head.join("\n"))
            .collect();
        assert!(!heads.is_empty(), "nobody followed the redirect");
        for head in heads {
            assert!(head.contains(" /moved "), "{head}");
            assert!(!head.contains("secret"), "{head}");
        }
    }
}

#[test]
fn a_node_cannot_send_an_answer_of_any_size() {
    // Blanks may stand before a JSON text, so nothing but the size is wrong with the second one.
    for (blanks, fits) in [(LIMIT - 200, true), (LIMIT, false)] {
        let (url, requests) = serve_node(move |method| {
            (method == "eth_getCode").then(|| {
                let mut answer = vec![b' '; blanks];
                answer.extend(br#"{"result":"0x6080604052600080fd"}"#);
                answer
            })
        });
        let output = fetch(&format!("size-{fits}"), &url);
        let message = stderr(&output);
        assert_eq!(output.status.success(), fits, "{message}");
        assert_eq!(
            message.contains("larger than 16777216 bytes"),
            !fits,
            "{message}"
        );
        // Asking again would load the same 16 MB again.
        let asked = requests
            .try_iter()
            .filter(|(_, body)| String::from_utf8_lossy(body).contains("eth_getCode"))
            .count();
        assert_eq!(asked, 1);
    }
}

/// A contract that reads its implementation from the slot of EIP-1967 and forwards every call.
#[test]
fn warnings_about_an_implementation_cannot_control_the_terminal() {
    let slot = "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
    let code = format!("0x365f5f375f5f365f7f{slot}545af43d5f5f3e3d5ff3");
    let (url, _requests) = serve_node(move |method| {
        let answer = match method {
            "eth_getCode" => json!({"result": code}),
            "eth_getStorageAt" | "debug_traceCall" => {
                json!({"error": {"code": 1, "message": "\u{9b}2J\u{7f}"}})
            }
            _ => return None,
        };
        Some(answer.to_string().into_bytes())
    });
    let output = fetch("implementation", &url);
    let text = stderr(&output);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("failed to read slot"), "{text}");
    assert!(text.contains("tracing a call failed"), "{text}");
    assert!(!text.chars().any(|c| c.is_control() && c != '\n'));
}

/// JSON-RPC 1.0 has both fields in every answer, and some nodes still send them.
#[test]
fn an_error_of_null_is_no_error() {
    let with_error = |error: Value| {
        serve_node(move |method| {
            let code = json!({"result": "0x6080604052600080fd", "error": error});
            (method == "eth_getCode").then(|| code.to_string().into_bytes())
        })
    };
    let (url, _requests) = with_error(Value::Null);
    let output = fetch("null-error", &url);
    assert!(output.status.success(), "{}", stderr(&output));

    let (url, _requests) = with_error(json!({"code": -32000, "message": "header not found"}));
    let output = fetch("error", &url);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("header not found"));
}

/// JSON escapes only the control characters below U+0020. U+009B alone starts an escape sequence.
#[test]
fn messages_of_a_node_cannot_control_or_flood_the_terminal() {
    // The first failure is only a warning, the second one ends the command.
    for (failing, exit_ok) in [("eth_blockNumber", true), ("eth_getCode", false)] {
        let (url, _requests) = serve_node(move |method| {
            let message = format!("\u{9b}2J\u{7f}ACCEPTED{}", "x".repeat(1 << 20));
            let error = json!({"error": {"code": 1, "message": message}});
            (method == failing).then(|| error.to_string().into_bytes())
        });
        let output = fetch(failing, &url);
        let text = stderr(&output);
        assert_eq!(output.status.success(), exit_ok);
        assert!(text.contains("ACCEPTED"), "the message is shown");
        assert!(text.contains("more bytes]"));
        assert!(text.len() < 20_000, "{}", text.len());
        assert!(!text.chars().any(|c| c.is_control() && c != '\n'));
    }
}
