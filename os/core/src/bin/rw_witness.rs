#![forbid(unsafe_code)]

//! Task 33 witness daemon. Runs in its own namespaces with its own state directory.
//! Usage: rw_witness --dir <dir> --sock <path> [--init]
//! Refuses to start if the state file is missing (unless --init) or fails its checksum.

use std::{fs, io::Write, os::unix::net::UnixListener, path::PathBuf, process::exit};

use northstar_os_core::cross_domain::{
    crash_at, ns_line, read_request, save_atomic, unhex32, witness_handle, Keys, WState,
};

fn opt(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn fail(msg: &str) -> ! {
    eprintln!("REFUSE {msg}");
    exit(3)
}

fn read_key(path: &std::path::Path) -> [u8; 32] {
    let t = fs::read_to_string(path).unwrap_or_else(|_| fail("missing key"));
    unhex32(t.trim()).unwrap_or_else(|| fail("bad key"))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = PathBuf::from(opt(&args, "--dir").unwrap_or_else(|| fail("--dir")));
    let sock = opt(&args, "--sock").unwrap_or_else(|| fail("--sock"));
    let init = args.iter().any(|a| a == "--init");

    let keys = Keys {
        witness: read_key(&dir.join("keys/witness.key")),
        executor: read_key(&dir.join("keys/executor.key")),
    };
    let state_path = dir.join("state.txt");
    let mut st = match fs::read_to_string(&state_path) {
        Ok(text) => WState::decode(&text).unwrap_or_else(|e| fail(&e)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if !init {
                fail("state missing and not --init");
            }
            let fresh = WState::default();
            save_atomic(&state_path, &fresh.encode()).unwrap_or_else(|_| fail("init write"));
            fresh
        }
        Err(_) => fail("state unreadable"),
    };
    let _ = fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).unwrap_or_else(|_| fail("bind"));
    println!("{}", ns_line("witness"));
    let _ = std::io::stdout().flush();

    for conn in listener.incoming() {
        let Ok(mut s) = conn else { continue };
        let Ok(line) = read_request(&s) else { continue };
        let req: Vec<&str> = line.split_whitespace().collect();
        let backup = st.clone();
        let (resp, changed) = witness_handle(&mut st, &keys, &req);
        let reply = if changed {
            crash_at("witness_before_commit");
            match save_atomic(&state_path, &st.encode()) {
                Ok(()) => {
                    crash_at("witness_after_commit");
                    resp
                }
                Err(_) => {
                    st = backup;
                    "ERR persist".to_string()
                }
            }
        } else {
            resp
        };
        // A client may have gone away; a failed reply write is not a state error.
        let _ = s.write_all(format!("{reply}\n").as_bytes());
    }
}
