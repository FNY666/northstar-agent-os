#![forbid(unsafe_code)]

//! Task 33 effect executor daemon. Runs in its own namespaces with its own ledger directory.
//! The external effect sink is a separate directory. The executor writes to it, but it is not
//! part of the executor's rollback domain.
//! Usage: rw_executor --dir <dir> --sock <path> --witness <link> --sink <dir> [--init]

use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::net::UnixListener,
    path::{Path, PathBuf},
    process::exit,
};

use northstar_os_core::cross_domain::{
    call, crash_at, digest_of, exec_mac, hex, ns_line, read_request, save_atomic, seal, unhex32,
    unseal, Fields, Key,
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

fn read_key(path: &Path) -> Key {
    let t = fs::read_to_string(path).unwrap_or_else(|_| fail("missing key"));
    unhex32(t.trim()).unwrap_or_else(|| fail("bad key"))
}

/// Ledger: highest generation executed per task, and per effect either in flight (None) or done.
#[derive(Default)]
struct Ledger {
    hw: BTreeMap<u64, Fields>,
    ex: BTreeMap<u64, Option<[u8; 32]>>,
}

impl Ledger {
    fn encode(&self) -> String {
        let mut body = String::new();
        for (t, f) in &self.hw {
            body += &format!("hw {t} {}\n", f.wire());
        }
        for (e, s) in &self.ex {
            match s {
                None => body += &format!("ex {e} F\n"),
                Some(d) => body += &format!("ex {e} D{}\n", hex(d)),
            }
        }
        seal(&body)
    }

    fn decode(text: &str) -> Result<Ledger, String> {
        let body = unseal(text)?;
        let mut l = Ledger::default();
        for line in body.lines() {
            let t: Vec<&str> = line.split_whitespace().collect();
            match t.as_slice() {
                ["hw", task, rest @ ..] if rest.len() == 8 => {
                    let f = Fields::parse(rest).ok_or("bad hw fields")?;
                    l.hw.insert(task.parse().map_err(|_| "bad hw")?, f);
                }
                ["ex", e, state] => {
                    let eff: u64 = e.parse().map_err(|_| "bad ex")?;
                    let v = if *state == "F" {
                        None
                    } else {
                        Some(unhex32(state.get(1..).unwrap_or("")).ok_or("bad digest")?)
                    };
                    l.ex.insert(eff, v);
                }
                _ => return Err(format!("unrecognized ledger line: {line}")),
            }
        }
        Ok(l)
    }
}

struct Ctx {
    dir: PathBuf,
    witness: String,
    sink: PathBuf,
    key: Key,
    ledger: Ledger,
}

impl Ctx {
    fn save(&self) -> Result<(), String> {
        save_atomic(&self.dir.join("ledger.txt"), &self.ledger.encode())
            .map_err(|e| format!("persist {e}"))
    }

    fn sink_path(&self, effect: u64) -> PathBuf {
        self.sink.join(format!("effect-{effect}"))
    }

    fn done_message(&self, effect: u64, d: &[u8; 32]) -> String {
        let dmsg = format!("DONE|{}|{}", effect, hex(d));
        format!(
            "DONE {} {} {}",
            effect,
            hex(d),
            hex(&exec_mac(&self.key, &dmsg))
        )
    }

    fn execute(&mut self, effect: u64, f: &Fields, grant: [u8; 32]) -> String {
        if let Some(state) = self.ledger.ex.get(&effect).cloned() {
            return match state {
                Some(d) => format!("DONE {}", hex(&d)),
                None => "REFUSE consumed_unknown".into(),
            };
        }
        if self.sink_path(effect).exists() {
            return "DUP".into();
        }
        // Read the head from the witness. Refuse when it reports a generation below what this
        // executor has already executed: that is a witness rollback, fenced here.
        let head = match call(&self.witness, &format!("HEAD {}", f.task)) {
            Ok(r) => r,
            Err(e) => return format!("REFUSE witness_unreachable {e}"),
        };
        let t: Vec<&str> = head.split_whitespace().collect();
        if t.first() != Some(&"HEAD") || t.len() != 12 {
            return "REFUSE no_head".into();
        }
        let Some(head_f) = Fields::parse(&t[3..11]) else {
            return "REFUSE no_head".into();
        };
        if let Some(hw) = self.ledger.hw.get(&f.task) {
            if head_f.gen < hw.gen {
                return format!(
                    "REFUSE witness_regression head={} hw={}",
                    head_f.gen, hw.gen
                );
            }
            // Same generation but different authority fields: a forked generation after a
            // witness rollback and re-claim. Refused.
            if head_f.gen == hw.gen && head_f != *hw {
                return "REFUSE forked_generation".into();
            }
        }
        let msg = format!("CONSUME|{}|{}|{}", effect, f.wire(), hex(&grant));
        let req = format!(
            "CONSUME {} {} {} {}",
            effect,
            f.wire(),
            hex(&grant),
            hex(&exec_mac(&self.key, &msg))
        );
        match call(&self.witness, &req) {
            Err(e) => return format!("REFUSE witness_unreachable {e}"),
            Ok(r) if r == "OK" => {}
            Ok(r) => return format!("REFUSE {r}"),
        }
        // The witness consumed the grant. The effect is in flight until the sink write.
        let advance = self.ledger.hw.get(&f.task).is_none_or(|hw| f.gen >= hw.gen);
        if advance {
            self.ledger.hw.insert(f.task, f.clone());
        }
        self.ledger.ex.insert(effect, None);
        if self.save().is_err() {
            return "REFUSE persist".into();
        }
        crash_at("exec_after_consume");

        let digest = digest_of(effect, f);
        let body = format!(
            "effect={effect} digest={digest} task={} attempt={} gen={}\n",
            f.task, f.attempt, f.gen
        );
        // create_new is the exclusive create: a second writer for the same effect fails here.
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.sink_path(effect))
        {
            Ok(mut file) => {
                if file
                    .write_all(body.as_bytes())
                    .and_then(|_| file.sync_all())
                    .is_err()
                {
                    return "REFUSE sink_write".into();
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return "DUP".into(),
            Err(_) => return "REFUSE sink_open".into(),
        }
        crash_at("exec_after_sink");

        let Some(d) = unhex32(&digest) else {
            return "REFUSE digest".into();
        };
        self.ledger.ex.insert(effect, Some(d));
        if self.save().is_err() {
            return "REFUSE persist_done".into();
        }
        // Report completion to the witness. If the witness is unreachable here, the ledger keeps
        // DONE and FINISH posts it later.
        let _ = call(&self.witness, &self.done_message(effect, &d));
        format!("DONE {}", hex(&d))
    }

    /// Post completion for an effect whose sink record exists (reconciliation path).
    fn finish(&mut self, effect: u64) -> String {
        let text = match fs::read_to_string(self.sink_path(effect)) {
            Ok(t) => t,
            Err(_) => return "REFUSE no_sink".into(),
        };
        let parsed = text
            .split_whitespace()
            .find_map(|kv| kv.strip_prefix("digest="))
            .and_then(unhex32);
        let Some(d) = parsed else {
            return "REFUSE sink_unparseable".into();
        };
        match call(&self.witness, &self.done_message(effect, &d)) {
            Ok(r) if r == "OK" => {
                self.ledger.ex.insert(effect, Some(d));
                let _ = self.save();
                format!("DONE {}", hex(&d))
            }
            Ok(r) => format!("REFUSE {r}"),
            Err(e) => format!("REFUSE witness_unreachable {e}"),
        }
    }
}

fn handle(ctx: &mut Ctx, line: &str) -> String {
    let t: Vec<&str> = line.split_whitespace().collect();
    match t.first().copied() {
        Some("HW") if t.len() == 2 => {
            let task: u64 = t[1].parse().unwrap_or(0);
            format!("HW {}", ctx.ledger.hw.get(&task).map_or(0, |f| f.gen))
        }
        Some("SINK") if t.len() == 2 => {
            let e: u64 = t[1].parse().unwrap_or(0);
            if ctx.sink_path(e).exists() {
                "SINK yes".into()
            } else {
                "SINK no".into()
            }
        }
        Some("FINISH") if t.len() == 2 => ctx.finish(t[1].parse().unwrap_or(0)),
        Some("EXECUTE") if t.len() == 11 => {
            let (Ok(effect), Some(f), Some(grant)) = (
                t[1].parse::<u64>(),
                Fields::parse(&t[2..10]),
                unhex32(t[10]),
            ) else {
                return "REFUSE malformed".into();
            };
            ctx.execute(effect, &f, grant)
        }
        _ => "REFUSE malformed".into(),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = PathBuf::from(opt(&args, "--dir").unwrap_or_else(|| fail("--dir")));
    let sock = opt(&args, "--sock").unwrap_or_else(|| fail("--sock"));
    let witness = opt(&args, "--witness").unwrap_or_else(|| fail("--witness"));
    let sink = PathBuf::from(opt(&args, "--sink").unwrap_or_else(|| fail("--sink")));
    let init = args.iter().any(|a| a == "--init");
    let key = read_key(&dir.join("keys/executor.key"));

    let ledger_path = dir.join("ledger.txt");
    let ledger = match fs::read_to_string(&ledger_path) {
        Ok(text) => Ledger::decode(&text).unwrap_or_else(|e| fail(&e)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if !init {
                fail("ledger missing and not --init");
            }
            let l = Ledger::default();
            save_atomic(&ledger_path, &l.encode()).unwrap_or_else(|_| fail("init write"));
            l
        }
        Err(_) => fail("ledger unreadable"),
    };
    let mut ctx = Ctx {
        dir,
        witness,
        sink,
        key,
        ledger,
    };
    let _ = fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).unwrap_or_else(|_| fail("bind"));
    println!("{}", ns_line("executor"));
    let _ = std::io::stdout().flush();

    for conn in listener.incoming() {
        let Ok(mut s) = conn else { continue };
        let Ok(line) = read_request(&s) else { continue };
        let reply = handle(&mut ctx, &line);
        // A controller may have crashed after sending. A failed reply write is not an error here.
        let _ = s.write_all(format!("{reply}\n").as_bytes());
    }
}
