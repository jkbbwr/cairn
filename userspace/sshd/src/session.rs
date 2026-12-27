//! SSH session command execution (`exec`) and interactive PTY-backed line-edited
//! shell (`shell`) for `cairn-sshd`.

use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::fmt::Write as _;

use cairn::prelude::*;
use cairn::std::{fs, process::Command, store, time};
use cairn::svc::pty::{
    PTY_DEFAULT_COLS, PTY_DEFAULT_ROWS, PTY_MODE_ECHO, PTY_MODE_ISIG, PTY_MODE_ONLCR, PTY_MODE_RAW,
    PtyClient,
};

use crate::pty_client::PtyBackend;

pub const SHELL_PROMPT: &str = "cairn-ssh ▸ ";

/// Outcome of running a single SSH command line.
pub struct CommandOutcome {
    pub status: u32,
    pub output: Vec<u8>,
    pub exit_shell: bool,
}

/// Interactive shell state for a single SSH `session` channel backed by [`PtyBackend`]
/// (`pty-svc` over SPSC when available, or local [`PtyPair`] fallback).
pub struct ShellSession {
    pub pty: Option<PtyBackend>,
    pub term: String,
    pub active: bool,
    pub line: String,
    pub skip_lf: bool,
    pub seen_interrupt_epoch: u64,
}

impl ShellSession {
    pub fn new() -> Self {
        Self {
            pty: None,
            term: String::new(),
            active: false,
            line: String::new(),
            skip_lf: false,
            seen_interrupt_epoch: 0,
        }
    }

    #[inline]
    pub fn has_pty(&self) -> bool {
        self.pty.is_some()
    }

    /// Attaches a Cairn [`PtyBackend`] (real `pty-svc` when `remote_client` is present, else
    /// local fallback) with initial dimensions from `pty-req`.
    pub fn attach_pty(
        &mut self,
        remote_client: Option<&Rc<RefCell<PtyClient>>>,
        term: String,
        cols: u32,
        rows: u32,
    ) {
        self.close_pty();
        let c = if cols == 0 {
            PTY_DEFAULT_COLS
        } else {
            cols.min(u16::MAX as u32) as u16
        };
        let r = if rows == 0 {
            PTY_DEFAULT_ROWS
        } else {
            rows.min(u16::MAX as u32) as u16
        };
        self.pty = Some(PtyBackend::open(remote_client, c, r));
        self.term = term;
        self.seen_interrupt_epoch = 0;
    }

    /// Applies an SSH `window-change` event to the backing [`PtyBackend`].
    pub fn resize_pty(&mut self, cols: u32, rows: u32) {
        if let Some(pty) = self.pty.as_mut() {
            let c = if cols == 0 {
                pty.cols()
            } else {
                cols.min(u16::MAX as u32) as u16
            };
            let r = if rows == 0 {
                pty.rows()
            } else {
                rows.min(u16::MAX as u32) as u16
            };
            let _ = pty.resize(c, r);
        }
    }

    /// Posts an out-of-band interrupt to the backing [`PtyBackend`], bumping `interrupt_epoch`.
    pub fn post_interrupt(&mut self) {
        if let Some(pty) = self.pty.as_mut()
            && let Ok(epoch) = pty.send_interrupt()
        {
            self.seen_interrupt_epoch = epoch;
        }
    }

    /// Cleanly closes both endpoints of any attached [`PtyBackend`].
    pub fn close_pty(&mut self) {
        if let Some(pty) = self.pty.as_mut() {
            pty.close();
        }
    }

    /// Formats terminal output through the backing [`PtyBackend`]'s `ONLCR` output discipline
    /// when a PTY is attached, or returns bytes verbatim for non-PTY sessions.
    pub fn format_output(&mut self, raw: &[u8]) -> Vec<u8> {
        match self.pty.as_mut() {
            Some(pty) => pty.format_output(raw),
            None => raw.to_vec(),
        }
    }

    /// Returns a read-only view of the attached [`PtyBackend`] and `TERM` name.
    pub fn pty_info(&self) -> Option<(&PtyBackend, &str)> {
        self.pty.as_ref().map(|p| (p, self.term.as_str()))
    }
}

/// Tokenizes a shell command line respecting single quotes, double quotes, and backslash escapes.
pub fn parse_command_line(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                cur.push(c);
            }
            continue;
        }
        if in_double {
            if c == '"' {
                in_double = false;
            } else if c == '\\' {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            } else {
                cur.push(c);
            }
            continue;
        }
        match c {
            '\'' => {
                in_single = true;
                in_token = true;
            }
            '"' => {
                in_double = true;
                in_token = true;
            }
            '\\' => {
                if let Some(next) = chars.next() {
                    cur.push(next);
                    in_token = true;
                }
            }
            ch if ch.is_ascii_whitespace() => {
                if in_token {
                    tokens.push(core::mem::take(&mut cur));
                    in_token = false;
                }
            }
            other => {
                cur.push(other);
                in_token = true;
            }
        }
    }
    if in_token {
        tokens.push(cur);
    }
    tokens
}

fn arch_name() -> &'static str {
    #[cfg(target_arch = "aarch64")]
    {
        "aarch64"
    }
    #[cfg(target_arch = "x86_64")]
    {
        "x86_64"
    }
    #[cfg(target_arch = "riscv64")]
    {
        "riscv64"
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        target_arch = "x86_64",
        target_arch = "riscv64"
    )))]
    {
        "unknown"
    }
}

/// Executes a command line for either SSH `exec` or interactive `shell`.
pub fn execute_command(
    cmd_line: &str,
    user: &str,
    env_vars: &[(String, String)],
    pty_info: Option<(&PtyBackend, &str)>,
) -> CommandOutcome {
    let tokens = parse_command_line(cmd_line.trim());
    if tokens.is_empty() {
        return CommandOutcome {
            status: 0,
            output: Vec::new(),
            exit_shell: false,
        };
    }

    let prog = tokens[0].as_str();
    let args = &tokens[1..];

    match prog {
        "exit" | "logout" => {
            let code = args
                .first()
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);
            CommandOutcome {
                status: code,
                output: Vec::new(),
                exit_shell: true,
            }
        }
        "help" => {
            let msg = "Cairn OS SSH built-ins:\n\
                       \x20 uname [-a]         Show OS and architecture\n\
                       \x20 id                 Show authenticated Cairn identity & capabilities\n\
                       \x20 pty | size | stty  Show active Cairn PTY geometry & discipline\n\
                       \x20 echo [args...]     Print arguments\n\
                       \x20 ls [path]          List directory entries (default /ext4)\n\
                       \x20 cat <path>         Read file or store:<object>\n\
                       \x20 store [ls|get|put|snaps]  Inspect/update cairn-store\n\
                       \x20 uptime             Show monotonic uptime\n\
                       \x20 exit [code]        Close SSH session\n\
                       Any other command spawns a Cairn binary via cairn.proc.v1.\n";
            CommandOutcome {
                status: 0,
                output: msg.as_bytes().to_vec(),
                exit_shell: false,
            }
        }
        "uname" => {
            let arch = arch_name();
            let text = if args.iter().any(|a| a == "-a" || a == "--all") {
                format!("Cairn OS 0.1.0 {arch} microkernel (native sshd)\n")
            } else if args.iter().any(|a| a == "-m") {
                format!("{arch}\n")
            } else {
                String::from("Cairn\n")
            };
            CommandOutcome {
                status: 0,
                output: text.into_bytes(),
                exit_shell: false,
            }
        }
        "id" => {
            let text = format!(
                "user={user} tier=user identity=cairn-domain caps=net,store,proc\n"
            );
            CommandOutcome {
                status: 0,
                output: text.into_bytes(),
                exit_shell: false,
            }
        }
        "pty" | "size" | "stty" => {
            let text = match pty_info {
                Some((pty, term)) => {
                    let st = pty.state();
                    let backend = pty.backend_name();
                    let pty_id = pty.pty_id();
                    let mode_name = if (st.mode_flags & PTY_MODE_RAW) != 0 {
                        "raw"
                    } else {
                        "cooked"
                    };
                    let onlcr = (st.mode_flags & PTY_MODE_ONLCR) != 0;
                    let isig = (st.mode_flags & PTY_MODE_ISIG) != 0;
                    let echo = (st.mode_flags & PTY_MODE_ECHO) != 0;
                    let term_label = if term.is_empty() { "unknown" } else { term };
                    if prog == "size" {
                        format!(
                            "{}x{} (cols={} rows={} resize_epoch={} backend={backend} id={pty_id})\n",
                            st.cols, st.rows, st.cols, st.rows, st.resize_epoch
                        )
                    } else {
                        format!(
                            "pty: active backend={backend} id={pty_id} term={term_label} size={}x{} mode={mode_name} (onlcr={onlcr} isig={isig} echo={echo}) resize_epoch={} interrupt_epoch={}\n",
                            st.cols, st.rows, st.resize_epoch, st.interrupt_epoch
                        )
                    }
                }
                None => String::from("pty: none (non-interactive session)\n"),
            };
            CommandOutcome {
                status: 0,
                output: text.into_bytes(),
                exit_shell: false,
            }
        }
        "echo" => {
            let mut text = args.join(" ");
            text.push('\n');
            CommandOutcome {
                status: 0,
                output: text.into_bytes(),
                exit_shell: false,
            }
        }
        "uptime" => {
            let secs = time::now_ns() / 1_000_000_000;
            let mins = secs / 60;
            let rem_s = secs % 60;
            let text = format!("up {mins}m {rem_s}s\n");
            CommandOutcome {
                status: 0,
                output: text.into_bytes(),
                exit_shell: false,
            }
        }
        "ls" => {
            let path = args.first().map(String::as_str).unwrap_or("/ext4");
            match fs::read_dir(path) {
                Ok(mut entries) => {
                    entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
                    let mut out = String::new();
                    for e in entries {
                        if e.is_dir {
                            let _ = writeln!(out, "d {:>10} {}/", "-", e.name);
                        } else {
                            let _ = writeln!(out, "- {:>10} {}", e.size, e.name);
                        }
                    }
                    CommandOutcome {
                        status: 0,
                        output: out.into_bytes(),
                        exit_shell: false,
                    }
                }
                Err(e) => CommandOutcome {
                    status: 1,
                    output: format!("ls: {path}: {e}\n").into_bytes(),
                    exit_shell: false,
                },
            }
        }
        "cat" => {
            let Some(target) = args.first() else {
                return CommandOutcome {
                    status: 1,
                    output: b"usage: cat <path | store:name>\n".to_vec(),
                    exit_shell: false,
                };
            };
            let res = if let Some(obj) = target.strip_prefix("store:") {
                store::get(obj)
            } else {
                fs::read(target)
            };
            match res {
                Ok(data) => CommandOutcome {
                    status: 0,
                    output: data,
                    exit_shell: false,
                },
                Err(e) => CommandOutcome {
                    status: 1,
                    output: format!("cat: {target}: {e}\n").into_bytes(),
                    exit_shell: false,
                },
            }
        }
        "store" => handle_store_builtin(args),
        _ => {
            let mut cmd = Command::new(prog);
            cmd.args(args.iter().map(String::as_str));
            for (k, v) in env_vars {
                cmd.env(k.as_str(), v.as_str());
            }
            match cmd.output() {
                Ok(out) => CommandOutcome {
                    status: if out.status < 0 { 1 } else { out.status as u32 },
                    output: out.stdout,
                    exit_shell: false,
                },
                Err(e) => CommandOutcome {
                    status: 127,
                    output: format!("sshd: {prog}: {e}\n").into_bytes(),
                    exit_shell: false,
                },
            }
        }
    }
}

fn handle_store_builtin(args: &[String]) -> CommandOutcome {
    let sub = args.first().map(String::as_str).unwrap_or("ls");
    match sub {
        "ls" | "list" => match store::list() {
            Ok(mut objs) => {
                objs.sort_by(|a, b| a.name.cmp(&b.name));
                let mut out = String::new();
                for o in objs {
                    let state = if o.sealed { "sealed" } else { "mutable" };
                    let _ = writeln!(out, "{:<8} {:>10} {}", state, o.size, o.name);
                }
                CommandOutcome {
                    status: 0,
                    output: out.into_bytes(),
                    exit_shell: false,
                }
            }
            Err(e) => CommandOutcome {
                status: 1,
                output: format!("store ls: {e}\n").into_bytes(),
                exit_shell: false,
            },
        },
        "get" => {
            let Some(name) = args.get(1) else {
                return CommandOutcome {
                    status: 1,
                    output: b"usage: store get <name>\n".to_vec(),
                    exit_shell: false,
                };
            };
            match store::get(name) {
                Ok(data) => CommandOutcome {
                    status: 0,
                    output: data,
                    exit_shell: false,
                },
                Err(e) => CommandOutcome {
                    status: 1,
                    output: format!("store get {name}: {e}\n").into_bytes(),
                    exit_shell: false,
                },
            }
        }
        "put" => {
            let Some(name) = args.get(1) else {
                return CommandOutcome {
                    status: 1,
                    output: b"usage: store put <name> <value...>\n".to_vec(),
                    exit_shell: false,
                };
            };
            let val = args[2..].join(" ");
            match store::put(name, val.as_bytes()) {
                Ok(()) => CommandOutcome {
                    status: 0,
                    output: format!("stored {} bytes in {name}\n", val.len()).into_bytes(),
                    exit_shell: false,
                },
                Err(e) => CommandOutcome {
                    status: 1,
                    output: format!("store put {name}: {e}\n").into_bytes(),
                    exit_shell: false,
                },
            }
        }
        "snaps" => match store::snap_list() {
            Ok(snaps) => {
                let mut out = String::new();
                for s in snaps {
                    let _ = writeln!(out, "#{} {} ({} objects)", s.id, s.name, s.object_count);
                }
                CommandOutcome {
                    status: 0,
                    output: out.into_bytes(),
                    exit_shell: false,
                }
            }
            Err(e) => CommandOutcome {
                status: 1,
                output: format!("store snaps: {e}\n").into_bytes(),
                exit_shell: false,
            },
        },
        other => CommandOutcome {
            status: 1,
            output: format!("store: unknown subcommand '{other}' (expected ls|get|put|snaps)\n")
                .into_bytes(),
            exit_shell: false,
        },
    }
}

#[cfg(test)]
#[allow(unsafe_code)]
mod tests {
    use super::*;
    use cairn::abi::{ActiveBitmap, CapId, ConsumerControl, Cqe, ProducerControl, RingConsumer, RingProducer, Sqe};
    use cairn::lowlevel::{SlabView, SystemRing};
    use cairn::svc::pty::{PtyTable, pty_op};
    use cairn::svc::{DEFAULT_MAX_BATCH, RpcServer};
    use core::ptr::NonNull;
    use std::boxed::Box;
    use std::thread;
    use std::vec;

    #[test]
    fn local_pty_backend_lifecycle_and_state_formatting() {
        let mut session = ShellSession::new();
        assert!(!session.has_pty());

        // Non-PTY session reports inactive cleanly.
        let none_out = execute_command("pty", "alice", &[], session.pty_info());
        assert_eq!(
            String::from_utf8(none_out.output).unwrap(),
            "pty: none (non-interactive session)\n"
        );

        // Attach local fallback PTY (when PTY_GRANT_ID is absent).
        session.attach_pty(None, String::from("xterm-256color"), 100, 32);
        assert!(session.has_pty());

        let pty_out = execute_command("pty", "alice", &[], session.pty_info());
        let pty_str = String::from_utf8(pty_out.output).unwrap();
        assert!(pty_str.contains("backend=local id=1"), "got: {pty_str}");
        assert!(pty_str.contains("term=xterm-256color"));
        assert!(pty_str.contains("size=100x32"));
        assert!(pty_str.contains("resize_epoch=0 interrupt_epoch=0"));

        // Resize + interrupt + ONLCR output discipline.
        session.resize_pty(132, 43);
        session.post_interrupt();
        assert_eq!(session.seen_interrupt_epoch, 1);

        let size_out = execute_command("size", "alice", &[], session.pty_info());
        let size_str = String::from_utf8(size_out.output).unwrap();
        assert!(size_str.contains("132x43"), "got: {size_str}");
        assert!(size_str.contains("resize_epoch=1"), "got: {size_str}");
        assert!(size_str.contains("backend=local id=1"), "got: {size_str}");

        let stty_out = execute_command("stty", "alice", &[], session.pty_info());
        let stty_str = String::from_utf8(stty_out.output).unwrap();
        assert!(stty_str.contains("interrupt_epoch=1"), "got: {stty_str}");

        assert_eq!(session.format_output(b"hello\nworld\n"), b"hello\r\nworld\r\n");

        session.close_pty();
        let st = session.pty.as_ref().unwrap().state();
        assert!(st.master_closed && st.slave_closed);
    }

    #[test]
    fn remote_pty_svc_backend_lifecycle_and_state_formatting() {
        const RING_LEN: u32 = 16;
        const SLAB_SLOT: u16 = 3;
        const SLAB_GEN: u16 = 7;
        const SLAB_SLOT_SIZE: u32 = 2048;
        const SLAB_SLOT_COUNT: u32 = 4;

        let peer_prod_raw = Box::into_raw(Box::new(ProducerControl::new()));
        let peer_cons_raw = Box::into_raw(Box::new(ConsumerControl::new()));
        let mut peer_sq = vec![Sqe::default(); RING_LEN as usize].into_boxed_slice();
        let mut peer_cq = vec![Cqe::default(); RING_LEN as usize].into_boxed_slice();

        let srv_sys_prod_raw = Box::into_raw(Box::new(ProducerControl::new()));
        let srv_sys_cons_raw = Box::into_raw(Box::new(ConsumerControl::new()));
        let mut srv_sys_sq = vec![Sqe::default(); RING_LEN as usize].into_boxed_slice();
        let mut srv_sys_cq = vec![Cqe::default(); RING_LEN as usize].into_boxed_slice();

        let mut slab_mem =
            vec![0u8; (SLAB_SLOT_SIZE * SLAB_SLOT_COUNT) as usize].into_boxed_slice();
        let slab_base = slab_mem.as_mut_ptr() as usize;

        let (peer_prod, peer_cons) = unsafe {
            let p = NonNull::new(peer_prod_raw).unwrap();
            let c = NonNull::new(peer_cons_raw).unwrap();
            let sq = NonNull::new(peer_sq.as_mut_ptr()).unwrap();
            let cq = NonNull::new(peer_cq.as_mut_ptr()).unwrap();
            (
                RingProducer::new(p, c, sq, RING_LEN, cq, RING_LEN),
                RingConsumer::new(p, c, sq, RING_LEN, cq, RING_LEN),
            )
        };
        let srv_sys_prod = unsafe {
            RingProducer::new(
                NonNull::new(srv_sys_prod_raw).unwrap(),
                NonNull::new(srv_sys_cons_raw).unwrap(),
                NonNull::new(srv_sys_sq.as_mut_ptr()).unwrap(),
                RING_LEN,
                NonNull::new(srv_sys_cq.as_mut_ptr()).unwrap(),
                RING_LEN,
            )
        };

        let server_thread = thread::spawn(move || {
            let mut srv_sys = SystemRing::new(srv_sys_prod);
            let srv_slab = unsafe {
                SlabView::new(
                    slab_base as *mut u8,
                    SLAB_SLOT,
                    SLAB_GEN,
                    SLAB_SLOT_SIZE,
                    SLAB_SLOT_COUNT,
                )
            };
            let bitmap = ActiveBitmap::new();
            let mut server = RpcServer::new(peer_cons, srv_slab, CapId(99), 1);
            let mut table = PtyTable::with_seed([0x10, 0x20, 0x30, 0x40]);

            server.run_loop::<DEFAULT_MAX_BATCH, PtyTable>(
                &mut srv_sys,
                &bitmap,
                &mut table,
                |_st, _idx| {},
                |_st, _sys| {},
                PtyTable::prepare_sqe,
                |op| op == pty_op::SHUTDOWN,
                |st, srv, _sys, sqe, err| st.handle_sqe(srv, &sqe, err),
            );
            // Verify sshd cleanly closed both master & slave tokens before shutdown!
            assert_eq!(table.active_count(), 0);
        });

        let client_slab = unsafe {
            SlabView::new(
                slab_base as *mut u8,
                SLAB_SLOT,
                SLAB_GEN,
                SLAB_SLOT_SIZE,
                SLAB_SLOT_COUNT,
            )
        };
        let client = Rc::new(RefCell::new(PtyClient::new(
            peer_prod,
            client_slab,
            CapId(88),
        )));

        let mut session = ShellSession::new();
        session.attach_pty(Some(&client), String::from("vt100"), 80, 24);
        assert!(session.has_pty());

        // Round-trip master_write -> slave_read via live pty-svc.
        {
            let pty = session.pty.as_mut().unwrap();
            assert_eq!(pty.master_write(b"uname\r"), Ok(6));
            let mut buf = [0u8; 32];
            let n = pty.slave_read(&mut buf).expect("slave_read over pty-svc");
            assert_eq!(&buf[..n], b"uname\n");
        }

        // Resize + Ctrl+C interrupt + live get_state() via `pty` and `size` commands.
        session.resize_pty(120, 40);
        session.post_interrupt();

        let pty_out = execute_command("pty", "cairn", &[], session.pty_info());
        let pty_str = String::from_utf8(pty_out.output).unwrap();
        assert!(pty_str.contains("backend=pty-svc id=1"), "got: {pty_str}");
        assert!(pty_str.contains("term=vt100"), "got: {pty_str}");
        assert!(pty_str.contains("size=120x40"), "got: {pty_str}");
        assert!(
            pty_str.contains("resize_epoch=1 interrupt_epoch=1"),
            "got: {pty_str}"
        );

        let size_out = execute_command("size", "cairn", &[], session.pty_info());
        let size_str = String::from_utf8(size_out.output).unwrap();
        assert!(
            size_str.contains("120x40 (cols=120 rows=40 resize_epoch=1 backend=pty-svc id=1)"),
            "got: {size_str}"
        );

        // Output formatting routes through pty-svc slave_write -> master_read with ONLCR.
        assert_eq!(session.format_output(b"ok\n"), b"ok\r\n");

        // Teardown closes both master & slave tokens on pty-svc.
        session.close_pty();
        drop(session);

        client
            .borrow_mut()
            .shutdown_service(&mut cairn::rt::OnDemandSysRing)
            .expect("shutdown pty-svc");
        server_thread.join().expect("pty-svc thread panicked");

        unsafe {
            drop(Box::from_raw(peer_prod_raw));
            drop(Box::from_raw(peer_cons_raw));
            drop(Box::from_raw(srv_sys_prod_raw));
            drop(Box::from_raw(srv_sys_cons_raw));
        }
    }
}
