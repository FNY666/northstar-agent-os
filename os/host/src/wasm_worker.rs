//! Interpreter-only half. No process grants, `Scratch`, audit, or host file APIs.
//! The production worker binary must install its OS policy before calling this.
use crate::wasm_wire::*;
use northstar_os_isolation::capability::CapabilityState;
const HOST_FUEL: u64 = 512;
use std::io::{self, Read, Write};
use wasmi::{
    core::TrapCode, Caller, CompilationMode, Config, Engine, Error, Linker, Memory, Module,
    StackLimits, Store, StoreLimits, StoreLimitsBuilder,
};

struct Guest<'a> {
    input: &'a mut dyn Read,
    output: &'a mut dyn Write,
    limits: StoreLimits,
    wire_fault: bool,
}

/// `landlock`, `seccomp` and `namespace` report whether a Landlock ruleset, a
/// seccomp filter and the requested namespaces are in force for this process.
/// `namespace_set` is the exact set of namespaces that are in force, so the
/// host can check the whole set and not a single flag. The host checks them
/// against the isolation it requested.
///
/// `capability` is the capability state the worker measured for itself
/// after it dropped its privileges. It travels with the frame as evidence:
/// the host does not take the word of the worker, it compares the state
/// with the one the kernel reports for the worker.
pub fn run(
    mut input: impl Read,
    mut output: impl Write,
    landlock: u8,
    seccomp: u8,
    namespace: u8,
    namespace_set: u8,
    capability: &CapabilityState,
) -> io::Result<()> {
    let mut ready = vec![READY, VERSION, landlock, seccomp, namespace, namespace_set];
    debug_assert_eq!(ready.len(), READY_CAPABILITY_OFFSET);
    let masks = [
        capability.inheritable,
        capability.permitted,
        capability.effective,
        capability.ambient,
        capability.bounding,
    ];
    debug_assert_eq!(masks.len(), READY_CAPABILITY_MASKS);
    for mask in masks {
        ready.extend_from_slice(&mask.to_le_bytes());
    }
    ready.push(u8::from(capability.no_new_privs));
    debug_assert_eq!(ready.len(), READY_FRAME);
    debug_assert_eq!(
        ready[READY_NO_NEW_PRIVS_OFFSET],
        u8::from(capability.no_new_privs)
    );
    send(&mut output, &ready)?;
    let request = frame(&mut input)?;
    let Some((&RUN, mut body)) = request.split_first() else {
        return Err(invalid());
    };
    let fuel = u64::from_be_bytes(take(&mut body).ok_or_else(invalid)?);
    let scalar = i32::from_be_bytes(take(&mut body).ok_or_else(invalid)?);
    if !(1..=MAX_FUEL).contains(&fuel) || body.len() > MAX_MODULE {
        return Err(invalid());
    }
    let mut guest = Guest {
        input: &mut input,
        output: &mut output,
        wire_fault: false,
        limits: StoreLimitsBuilder::new()
            .memory_size(1024 * 1024)
            .memories(1)
            .tables(1)
            .table_elements(1024)
            .instances(1)
            .build(),
    };
    let result = interpret(&mut guest, body, scalar, fuel)?;
    match result {
        Ok((value, fuel)) => {
            let mut frame = vec![RESULT, OK];
            frame.extend(value.to_be_bytes());
            frame.extend(fuel.to_be_bytes());
            send(&mut output, &frame)
        }
        Err(code) => send(&mut output, &[RESULT, code]),
    }
}

fn interpret(
    guest: &mut Guest<'_>,
    bytes: &[u8],
    input: i32,
    fuel: u64,
) -> io::Result<Result<(i32, u64), u8>> {
    let mut config = Config::default();
    config
        .consume_fuel(true)
        .floats(false)
        .wasm_memory64(false)
        .wasm_multi_memory(false)
        .wasm_custom_page_sizes(false)
        .compilation_mode(CompilationMode::Eager)
        .set_stack_limits(StackLimits::new(128, 4096, 64).expect("fixed limits"));
    let engine = Engine::new(&config);
    let Ok(module) = Module::new(&engine, bytes) else {
        return Ok(Err(INVALID_MODULE));
    };
    let mut store = Store::new(&engine, guest);
    store.limiter(|g| &mut g.limits);
    store.set_fuel(fuel).map_err(|_| invalid())?;
    let mut linker = Linker::<&mut Guest<'_>>::new(&engine);
    linker
        .func_wrap(
            "northstar",
            "scratch_read",
            |c: Caller<'_, &mut Guest<'_>>, p: i32, pl: i32, b: i32, bl: i32| {
                scratch(c, OP_READ, p, pl, b, bl)
            },
        )
        .expect("fixed ABI");
    linker
        .func_wrap(
            "northstar",
            "scratch_write",
            |c: Caller<'_, &mut Guest<'_>>, p: i32, pl: i32, b: i32, bl: i32| {
                scratch(c, OP_WRITE, p, pl, b, bl)
            },
        )
        .expect("fixed ABI");
    linker
        .func_wrap(
            "northstar",
            "net_connect",
            |mut c: Caller<'_, &mut Guest<'_>>| -> Result<i32, Error> {
                rpc(c.data_mut(), &[CALL, OP_NET, CALL_OK])?;
                Err(Error::new("network proxy is unavailable"))
            },
        )
        .expect("fixed ABI");
    let Ok(instance) = linker.instantiate(&mut store, &module) else {
        return Ok(Err(LINK_DENIED));
    };
    let Ok(instance) = instance.ensure_no_start(&mut store) else {
        return Ok(Err(START_DENIED));
    };
    let Ok(run) = instance.get_typed_func::<i32, i32>(&store, "run") else {
        return Ok(Err(ENTRYPOINT));
    };
    let result = run.call(&mut store, input);
    if store.data().wire_fault {
        return Err(invalid());
    }
    Ok(match result {
        Ok(out) => Ok((out, store.get_fuel().map_err(|_| invalid())?)),
        Err(e) if e.as_trap_code() == Some(TrapCode::OutOfFuel) => Err(OUT_OF_FUEL),
        Err(_) => Err(GUEST_TRAP),
    })
}

fn rpc(g: &mut Guest<'_>, call: &[u8]) -> Result<Vec<u8>, Error> {
    match send(&mut g.output, call).and_then(|()| frame(&mut g.input)) {
        Ok(reply) => Ok(reply),
        Err(_) => {
            g.wire_fault = true;
            Err(Error::new("broker pipe closed"))
        }
    }
}

fn range(
    memory: Memory,
    ctx: &Caller<'_, &mut Guest<'_>>,
    ptr: i32,
    len: i32,
    max: usize,
) -> Option<(usize, usize)> {
    let offset = usize::try_from(ptr).ok()?;
    let len = usize::try_from(len).ok()?;
    if len > max || offset.checked_add(len)? > memory.data(ctx).len() {
        return None;
    }
    Some((offset, len))
}

fn scratch(
    mut c: Caller<'_, &mut Guest<'_>>,
    op: u8,
    path: i32,
    path_len: i32,
    buf: i32,
    buf_len: i32,
) -> Result<i32, Error> {
    let args = c
        .get_export("memory")
        .and_then(wasmi::Extern::into_memory)
        .and_then(|mem| {
            Some((
                mem,
                range(mem, &c, path, path_len, MAX_PATH)?,
                range(mem, &c, buf, buf_len, MAX_IO)?,
            ))
        });
    let Some((mem, (path, path_len), (buf, len))) = args else {
        rpc(c.data_mut(), &[CALL, op, CALL_BUFFER])?;
        return Err(Error::new("invalid guest buffer"));
    };
    let Some(fuel) = c
        .get_fuel()?
        .checked_sub(HOST_FUEL + (path_len + len) as u64)
    else {
        rpc(c.data_mut(), &[CALL, op, CALL_FUEL])?;
        return Err(TrapCode::OutOfFuel.into());
    };
    c.set_fuel(fuel)?;
    let mut call = vec![CALL, op, CALL_OK];
    call.extend((path_len as u16).to_be_bytes());
    call.extend((len as u32).to_be_bytes());
    call.extend(&mem.data(&c)[path..path + path_len]);
    if op == OP_WRITE {
        call.extend(&mem.data(&c)[buf..buf + len]);
    }
    let reply = rpc(c.data_mut(), &call)?;
    let Some((&REPLY, mut rest)) = reply.split_first() else {
        return Err(Error::new("invalid broker reply"));
    };
    let n = u32::from_be_bytes(take(&mut rest).ok_or_else(|| Error::new("invalid reply size"))?)
        as usize;
    if n > len
        || (op == OP_READ && rest.len() != n)
        || (op == OP_WRITE && (n != len || !rest.is_empty()))
    {
        return Err(Error::new("invalid broker reply payload"));
    }
    if op == OP_READ {
        mem.data_mut(&mut c)[buf..buf + n].copy_from_slice(rest);
    }
    Ok(n as i32)
}
