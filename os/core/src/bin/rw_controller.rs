#![forbid(unsafe_code)]

//! Task 33 controller. A one-shot process in its own namespaces with its own state directory.
//! Commands:
//!   claim   --task T --attempt A --baseline HEX --policy P --verifier V
//!   head    --task T
//!   effect  --task T --effect E      (refuses to act unless the witness head is still ours)
//!   reconcile --task T --effect E    (asks the witness first; never resends an unknown effect)
//!   status  --effect E
//! Global: --dir D --id N --witness <link> --exec <link>
//! Each run prints one `ID ...` namespace line and one `RESULT ...` line.

use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    path::PathBuf,
    process::exit,
};

use northstar_os_core::cross_domain::{
    call, crash_at, hex, ns_line, save_atomic, seal, unhex32, unseal, Fields,
};

fn opt(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn need(args: &[String], name: &str) -> String {
    opt(args, name).unwrap_or_else(|| {
        println!("RESULT BAD_ARGS missing {name}");
        exit(2)
    })
}

fn num(s: &str) -> u64 {
    s.parse().unwrap_or_else(|_| {
        println!("RESULT BAD_ARGS number {s}");
        exit(2)
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Eff {
    Intent,
    Granted([u8; 32]),
    Sent([u8; 32]),
    Done([u8; 32]),
    Refused(String),
}

#[derive(Default)]
struct Ctl {
    max_gen: BTreeMap<u64, u64>,
    receipts: BTreeMap<u64, (Fields, [u8; 32])>,
    pending: Option<(u64, u64, [u8; 32], u64, u64, u64)>,
    eff: BTreeMap<u64, Eff>,
    intent_task: BTreeMap<u64, u64>,
}

impl Ctl {
    fn encode(&self) -> String {
        let mut body = String::new();
        for (task, g) in &self.max_gen {
            body += &format!("maxg {task} {g}\n");
        }
        for (f, mac) in self.receipts.values() {
            body += &format!("receipt {} {}\n", f.wire(), hex(mac));
        }
        if let Some((task, attempt, base, policy, verifier, expected)) = &self.pending {
            body += &format!(
                "pending {task} {attempt} {} {policy} {verifier} {expected}\n",
                hex(base)
            );
        }
        for (e, task) in &self.intent_task {
            body += &format!("itask {e} {task}\n");
        }
        for (e, s) in &self.eff {
            let line = match s {
                Eff::Intent => "I".to_string(),
                Eff::Granted(g) => format!("G {}", hex(g)),
                Eff::Sent(g) => format!("S {}", hex(g)),
                Eff::Done(d) => format!("D {}", hex(d)),
                Eff::Refused(r) => format!("R {r}"),
            };
            body += &format!("eff {e} {line}\n");
        }
        seal(&body)
    }

    fn decode(text: &str) -> Result<Ctl, String> {
        let body = unseal(text)?;
        let mut c = Ctl::default();
        for line in body.lines() {
            let t: Vec<&str> = line.split_whitespace().collect();
            match t.first().copied() {
                Some("maxg") if t.len() == 3 => {
                    c.max_gen.insert(num(t[1]), num(t[2]));
                }
                Some("receipt") if t.len() == 10 => {
                    let f = Fields::parse(&t[1..9]).ok_or("bad receipt")?;
                    c.receipts
                        .insert(f.task, (f, unhex32(t[9]).ok_or("bad mac")?));
                }
                Some("pending") if t.len() == 7 => {
                    c.pending = Some((
                        t[1].parse().map_err(|_| "bad")?,
                        t[2].parse().map_err(|_| "bad")?,
                        unhex32(t[3]).ok_or("bad")?,
                        t[4].parse().map_err(|_| "bad")?,
                        t[5].parse().map_err(|_| "bad")?,
                        t[6].parse().map_err(|_| "bad")?,
                    ));
                }
                Some("itask") if t.len() == 3 => {
                    c.intent_task.insert(num(t[1]), num(t[2]));
                }
                Some("eff") if t.len() >= 3 => {
                    let e: u64 = t[1].parse().map_err(|_| "bad effect")?;
                    let s = match t[2] {
                        "I" => Eff::Intent,
                        "G" => Eff::Granted(unhex32(t.get(3).ok_or("bad")?).ok_or("bad")?),
                        "S" => Eff::Sent(unhex32(t.get(3).ok_or("bad")?).ok_or("bad")?),
                        "D" => Eff::Done(unhex32(t.get(3).ok_or("bad")?).ok_or("bad")?),
                        "R" => Eff::Refused(t.get(3).unwrap_or(&"").to_string()),
                        _ => return Err("bad eff state".into()),
                    };
                    c.eff.insert(e, s);
                }
                _ => return Err(format!("unrecognized state line: {line}")),
            }
        }
        Ok(c)
    }
}

struct Paths {
    dir: PathBuf,
    witness: String,
    exec: String,
}

fn load(p: &Paths) -> Ctl {
    match fs::read_to_string(p.dir.join("ctl.txt")) {
        Ok(t) => Ctl::decode(&t).unwrap_or_else(|e| {
            println!("RESULT STATE_REFUSED {e}");
            exit(3)
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ctl::default(),
        Err(_) => {
            println!("RESULT STATE_REFUSED unreadable");
            exit(3)
        }
    }
}

fn save(p: &Paths, c: &Ctl) {
    if save_atomic(&p.dir.join("ctl.txt"), &c.encode()).is_err() {
        println!("RESULT PERSIST_FAILED");
        exit(4)
    }
}

/// Parse `HEAD now beat <8 fields> mac`. `NONE ...` means no domain yet.
fn head(p: &Paths, task: u64) -> Result<Option<(Fields, [u8; 32])>, String> {
    let r = call(&p.witness, &format!("HEAD {task}"))?;
    let t: Vec<&str> = r.split_whitespace().collect();
    match t.first().copied() {
        Some("NONE") => Ok(None),
        Some("HEAD") if t.len() == 12 => {
            let f = Fields::parse(&t[3..11]).ok_or("bad head")?;
            Ok(Some((f, unhex32(t[11]).ok_or("bad mac")?)))
        }
        _ => Err(format!("bad head reply: {r}")),
    }
}

fn executor_hw(p: &Paths, task: u64) -> Result<u64, String> {
    let r = call(&p.exec, &format!("HW {task}"))?;
    r.strip_prefix("HW ")
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| format!("bad hw reply: {r}"))
}

fn executor_sink(p: &Paths, effect: u64) -> Result<bool, String> {
    Ok(call(&p.exec, &format!("SINK {effect}"))? == "SINK yes")
}

/// Ask the executor to post completion for an effect whose sink record exists.
fn finish_via_executor(p: &Paths, c: &mut Ctl, effect: u64) -> String {
    match call(&p.exec, &format!("FINISH {effect}")) {
        Ok(r) => match r.strip_prefix("DONE ").and_then(unhex32) {
            Some(d) => {
                c.eff.insert(effect, Eff::Done(d));
                save(p, c);
                format!("RESULT DONE_RECONCILED {}", hex(&d))
            }
            None => format!("RESULT FINISH_REFUSED {r}"),
        },
        Err(e) => format!("RESULT FINISH_UNREACHABLE {e}"),
    }
}

/// Send one EXECUTE with a grant and handle the reply. A crash point sits between the send
/// and the read, which is the lost-receipt window.
fn exec_send(p: &Paths, c: &mut Ctl, effect: u64, grant: [u8; 32], f: &Fields) -> String {
    c.eff.insert(effect, Eff::Sent(grant));
    save(p, c);
    let mut s = match UnixStream::connect(&p.exec) {
        Ok(s) => s,
        Err(e) => {
            // Connect failed: nothing was delivered, so the grant is still only granted.
            c.eff.insert(effect, Eff::Granted(grant));
            save(p, c);
            return format!("RESULT EXECUTOR_UNREACHABLE {e}");
        }
    };
    let line = format!("EXECUTE {} {} {}\n", effect, f.wire(), hex(&grant));
    if s.write_all(line.as_bytes()).is_err() || s.flush().is_err() {
        return "RESULT EXECUTOR_LOST send".into();
    }
    crash_at("ctl_after_send");
    let mut reply = String::new();
    let _ = BufReader::new(&s).read_line(&mut reply);
    let reply = reply.trim_end();
    if let Some(d) = reply.strip_prefix("DONE ").and_then(unhex32) {
        crash_at("ctl_after_recv_before_persist");
        c.eff.insert(effect, Eff::Done(d));
        save(p, c);
        return format!("RESULT DONE {}", hex(&d));
    }
    if reply == "DUP" {
        return "RESULT UNKNOWN_DUP reconcile_required".into();
    }
    if let Some(r) = reply.strip_prefix("REFUSE ") {
        c.eff.insert(effect, Eff::Refused(r.replace(' ', "_")));
        save(p, c);
        return format!("RESULT REFUSED {r}");
    }
    // Empty or unparseable reply: the state stays Sent (unknown), and reconcile decides.
    "RESULT UNKNOWN_NO_REPLY reconcile_required".into()
}

/// Decide what to do with an effect from the witness's view. Never resend a consumed effect.
fn drive(p: &Paths, c: &mut Ctl, effect: u64) -> String {
    let status = match call(&p.witness, &format!("STATUS {effect}")) {
        Ok(s) => s,
        Err(e) => return format!("RESULT UNREACHABLE {e}"),
    };
    let t: Vec<&str> = status.split_whitespace().collect();
    match t.get(1).copied() {
        Some("D") => {
            let d = t.get(2).and_then(|v| unhex32(v));
            if let Some(d) = d {
                c.eff.insert(effect, Eff::Done(d));
                save(p, c);
            }
            "RESULT DONE_WITNESS".into()
        }
        Some("C") => match executor_sink(p, effect) {
            Ok(true) => finish_via_executor(p, c, effect),
            Ok(false) => "RESULT UNKNOWN_CONSUMED_NOT_EXECUTED no_auto_resend".into(),
            Err(e) => format!("RESULT EXECUTOR_UNREACHABLE {e}"),
        },
        Some("G") => {
            let Some(grant) = t.get(2).and_then(|v| unhex32(v)) else {
                return "RESULT BAD_STATUS".into();
            };
            // The witness's own fields for this grant (may differ from our receipt).
            let Some(f) = Fields::parse(&t[3..11]) else {
                return "RESULT BAD_STATUS".into();
            };
            match executor_sink(p, effect) {
                Ok(true) => finish_via_executor(p, c, effect),
                Ok(false) => exec_send(p, c, effect, grant, &f),
                Err(e) => format!("RESULT EXECUTOR_UNREACHABLE {e}"),
            }
        }
        Some("NONE") => {
            let Some((f, mac)) = c.receipts.get(&effect_task(c, effect)).cloned() else {
                return "RESULT NO_RECEIPT".into();
            };
            let r = match call(
                &p.witness,
                &format!("GRANT {} {} {}", effect, f.wire(), hex(&mac)),
            ) {
                Ok(r) => r,
                Err(e) => return format!("RESULT UNREACHABLE {e}"),
            };
            match r.strip_prefix("OK ").and_then(unhex32) {
                Some(grant) => {
                    c.eff.insert(effect, Eff::Granted(grant));
                    save(p, c);
                    crash_at("ctl_after_grant");
                    exec_send(p, c, effect, grant, &f)
                }
                None => {
                    c.eff.insert(effect, Eff::Refused(r.replace(' ', "_")));
                    save(p, c);
                    format!("RESULT REFUSED {r}")
                }
            }
        }
        _ => format!("RESULT BAD_STATUS {status}"),
    }
}

/// The task an effect was started for. Set when the intent is recorded.
fn effect_task(c: &Ctl, effect: u64) -> u64 {
    c.intent_task.get(&effect).copied().unwrap_or(0)
}

fn cmd_claim(p: &Paths, args: &[String]) -> String {
    let task = num(&need(args, "--task"));
    let attempt = num(&need(args, "--attempt"));
    let baseline = unhex32(&need(args, "--baseline")).unwrap_or_else(|| {
        println!("RESULT BAD_ARGS baseline");
        exit(2)
    });
    let policy = num(&need(args, "--policy"));
    let verifier = num(&need(args, "--verifier"));
    let me = num(&need(args, "--id"));
    let mut c = load(p);
    if c.receipts.contains_key(&task) {
        return "RESULT HAVE_RECEIPT".into();
    }
    // Recovery: a previous claim may have been committed by the witness without our reply.
    if let Some((ptask, pattempt, pbase, ppolicy, pver, _)) = c.pending.take() {
        let h = match head(p, ptask) {
            Ok(h) => h,
            Err(e) => {
                c.pending = Some((ptask, pattempt, pbase, ppolicy, pver, 0));
                save(p, &c);
                return format!("RESULT UNREACHABLE {e}");
            }
        };
        if let Some((f, mac)) = h {
            if f.owner == me
                && f.task == ptask
                && f.attempt == pattempt
                && f.baseline == pbase
                && f.policy == ppolicy
                && f.verifier == pver
            {
                // The old claim was committed by the witness; keep its receipt for that task.
                // This is recorded for that task only and does not change this claim's result.
                let g = c.max_gen.entry(f.task).or_insert(0);
                *g = (*g).max(f.gen);
                c.receipts.insert(f.task, (f, mac));
                save(p, &c);
            }
        }
        save(p, &c);
    }
    if let Some((f, _)) = c.receipts.get(&task) {
        // Recovery adopted this task's committed claim, so there is nothing new to claim.
        let gen = f.gen;
        save(p, &c);
        return format!("RESULT HAVE_RECEIPT gen={gen}");
    }
    let h = match head(p, task) {
        Ok(h) => h,
        Err(e) => return format!("RESULT UNREACHABLE {e}"),
    };
    let local = c.max_gen.get(&task).copied().unwrap_or(0);
    let expected = match &h {
        Some((f, _)) => {
            if f.gen < local {
                return format!("RESULT WITNESS_REGRESSION head={} local={}", f.gen, local);
            }
            c.max_gen.insert(task, local.max(f.gen));
            f.rev
        }
        None => 0,
    };
    c.pending = Some((task, attempt, baseline, policy, verifier, expected));
    save(p, &c);
    crash_at("ctl_after_pending");
    let r = match call(
        &p.witness,
        &format!(
            "CLAIM {task} {attempt} {me} {expected} {} {policy} {verifier}",
            hex(&baseline)
        ),
    ) {
        Ok(r) => r,
        Err(e) => return format!("RESULT UNREACHABLE {e}"),
    };
    let t: Vec<&str> = r.split_whitespace().collect();
    if t.first() == Some(&"OK") && t.len() == 11 {
        let Some(f) = Fields::parse(&t[2..10]) else {
            return "RESULT BAD_REPLY".into();
        };
        let Some(mac) = unhex32(t[10]) else {
            return "RESULT BAD_REPLY".into();
        };
        crash_at("ctl_after_claim_resp");
        let gen = f.gen;
        let g = c.max_gen.entry(task).or_insert(0);
        *g = (*g).max(gen);
        c.receipts.insert(task, (f, mac));
        c.pending = None;
        save(p, &c);
        return format!("RESULT CLAIMED gen={gen}");
    }
    c.pending = None;
    save(p, &c);
    format!("RESULT {}", r.replace(' ', "_"))
}

fn cmd_effect(p: &Paths, args: &[String]) -> String {
    let task = num(&need(args, "--task"));
    let effect = num(&need(args, "--effect"));
    let mut c = load(p);
    let Some((f, _)) = c.receipts.get(&task).cloned() else {
        return "RESULT NO_RECEIPT".into();
    };
    let h = match head(p, task) {
        Ok(h) => h,
        Err(e) => return format!("RESULT UNREACHABLE {e}"),
    };
    let Some((hf, _)) = h else {
        return "RESULT SUPERSEDED no_domain".into();
    };
    let local = c.max_gen.get(&task).copied().unwrap_or(0);
    if hf.gen < local {
        return format!("RESULT WITNESS_REGRESSION head={} local={}", hf.gen, local);
    }
    c.max_gen.insert(task, local.max(hf.gen));
    if hf != f {
        save(p, &c);
        return format!("RESULT SUPERSEDED head_gen={} our_gen={}", hf.gen, f.gen);
    }
    let fresh = !c.eff.contains_key(&effect);
    if fresh {
        match executor_hw(p, task) {
            Ok(hw) if hw > hf.gen => {
                save(p, &c);
                return format!("RESULT EXECUTOR_REGRESSION hw={hw} head={}", hf.gen);
            }
            Ok(_) => {}
            Err(e) => return format!("RESULT EXECUTOR_UNREACHABLE {e}"),
        }
        // Intent first: a crash after this point is recovered through the witness, not by a
        // blind resend.
        c.eff.insert(effect, Eff::Intent);
        c.intent_task.insert(effect, task);
        save(p, &c);
        crash_at("ctl_after_intent");
    }
    save(p, &c);
    drive(p, &mut c, effect)
}

fn cmd_reconcile(p: &Paths, args: &[String]) -> String {
    let effect = num(&need(args, "--effect"));
    let mut c = load(p);
    if !c.eff.contains_key(&effect) {
        return "RESULT NONE".into();
    }
    drive(p, &mut c, effect)
}

fn cmd_head(p: &Paths, args: &[String]) -> String {
    let task = num(&need(args, "--task"));
    match head(p, task) {
        Ok(Some((f, _))) => format!("RESULT HEAD gen={} rev={} owner={}", f.gen, f.rev, f.owner),
        Ok(None) => "RESULT HEAD none".into(),
        Err(e) => format!("RESULT UNREACHABLE {e}"),
    }
}

fn cmd_status(p: &Paths, args: &[String]) -> String {
    let effect = num(&need(args, "--effect"));
    let c = load(p);
    let state = match c.eff.get(&effect) {
        None => "none".to_string(),
        Some(Eff::Intent) => "intent".into(),
        Some(Eff::Granted(g)) => format!("granted grant={}", hex(g)),
        Some(Eff::Sent(g)) => format!("sent_unknown grant={}", hex(g)),
        Some(Eff::Done(d)) => format!("done digest={}", hex(d)),
        Some(Eff::Refused(r)) => format!("refused {r}"),
    };
    let receipt = c
        .receipts
        .values()
        .map(|(f, _)| format!("task{}:gen{}", f.task, f.gen))
        .collect::<Vec<_>>()
        .join(",");
    format!("RESULT STATUS state={state} receipts=[{receipt}]")
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).cloned().unwrap_or_default();
    println!(
        "{}",
        ns_line(&format!(
            "controller-{}",
            opt(&args, "--id").unwrap_or_default()
        ))
    );
    let _ = std::io::stdout().flush();
    let p = Paths {
        dir: PathBuf::from(need(&args, "--dir")),
        witness: need(&args, "--witness"),
        exec: need(&args, "--exec"),
    };
    let out = match cmd.as_str() {
        "claim" => cmd_claim(&p, &args),
        "effect" => cmd_effect(&p, &args),
        "reconcile" => cmd_reconcile(&p, &args),
        "head" => cmd_head(&p, &args),
        "status" => cmd_status(&p, &args),
        _ => "RESULT BAD_COMMAND".into(),
    };
    println!("{out}");
}
