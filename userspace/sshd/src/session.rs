//! SSH session command execution (`exec`) and interactive line-edited shell (`shell`)
//! for `cairn-sshd`.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use cairn::prelude::*;
use cairn::std::{fs, process::Command, store, time};

pub const SHELL_PROMPT: &str = "cairn-ssh ▸ ";

/// Outcome of running a single SSH command line.
pub struct CommandOutcome {
    pub status: u32,
    pub output: Vec<u8>,
    pub exit_shell: bool,
}

/// Interactive shell state for a single SSH `session` channel.
pub struct ShellSession {
    pub pty: bool,
    pub active: bool,
    pub line: String,
    pub skip_lf: bool,
}

impl ShellSession {
    pub fn new(pty: bool) -> Self {
        Self {
            pty,
            active: false,
            line: String::new(),
            skip_lf: false,
        }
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

/// Formats output newlines: converts bare `\n` to `\r\n` only when a PTY is active.
pub fn format_for_terminal(raw: &[u8], pty: bool) -> Vec<u8> {
    if !pty {
        return raw.to_vec();
    }
    let mut out = Vec::with_capacity(raw.len() + 32);
    let mut prev = 0u8;
    for &b in raw {
        if b == b'\n' && prev != b'\r' {
            out.push(b'\r');
        }
        out.push(b);
        prev = b;
    }
    out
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
pub fn execute_command(cmd_line: &str, user: &str, env_vars: &[(String, String)]) -> CommandOutcome {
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
                       \x20 id                 Show authenticated user & capability scope\n\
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
                "uid=0({user}) gid=0(cairn) groups=0(cairn) capabilities=net,fs,store,proc\n"
            );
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
