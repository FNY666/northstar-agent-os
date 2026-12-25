use northstar_kernel_core::hex_contract::{HexRequest, HexResponse};
use northstar_kernel_core::{Operation, ROOT_TASK_ID};
use std::env;
use std::io::{self, BufRead, Write};

fn string_field(line: &str, field: &str) -> Option<String> {
    let needle = format!("\"{field}\":\"");
    let start = line.find(&needle)? + needle.len();
    let rest = &line[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn u64_id(value: &str) -> u64 {
    value.bytes().fold(0xcbf29ce484222325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3)
    })
}

fn json_escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let compact = args.iter().any(|arg| arg == "--compact");
    let egress = args.iter().any(|arg| arg == "--egress");
    let mismatch_every = args
        .iter()
        .position(|arg| arg == "--mismatch-every")
        .and_then(|index| args.get(index + 1))
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(0);
    let stdin = io::stdin();
    let mut stdout = io::BufWriter::new(io::stdout());
    for (index, line) in stdin.lock().lines().enumerate() {
        let line = match line {
            Ok(line) => line,
            Err(_) => break,
        };
        let Some(request_id) = string_field(&line, "request_id") else {
            let _ = writeln!(stdout, "{{\"error\":\"invalid_request\"}}");
            let _ = stdout.flush();
            continue;
        };
        let request = HexRequest::new(
            u64_id(&request_id),
            ROOT_TASK_ID,
            Operation::QueryContract,
            0,
        );
        let response = HexResponse::success(request.request_id, 1);
        let text = if mismatch_every > 0 && (index as u64) % mismatch_every == 0 {
            "rust-injected-mismatch"
        } else {
            "soak-primary"
        };
        let _contract_version = response.version;
        let _result_tag = response.result_tag;
        if egress {
            let http_status = if mismatch_every > 0 && (index as u64) % mismatch_every == 0 {
                201
            } else {
                200
            };
            let output = format!(
                "{{\"request_id\":\"{}\",\"status\":\"ok\",\"http_status\":{},\"headers\":{{\"content-type\":\"text/plain\"}},\"body_b64\":\"c29hay1wcmltYXJ5\",\"truncated\":false,\"deny_code\":\"\",\"reason\":\"\",\"errors\":[]}}",
                json_escape(&request_id), http_status
            );
            let _ = writeln!(stdout, "{output}");
            let _ = stdout.flush();
            continue;
        }
        if compact {
            let _ = writeln!(stdout, "{}\t{}", request_id, text);
            let _ = stdout.flush();
            continue;
        }
        let output = format!(
            "{{\"request_id\":\"{}\",\"status\":\"ok\",\"text\":\"{}\",\"error\":\"\",\"errors\":[],\"truncated\":false,\"wire_mode\":\"unchecked\"}}",
            json_escape(&request_id), text
        );
        let _ = writeln!(stdout, "{output}");
        let _ = stdout.flush();
    }
}
