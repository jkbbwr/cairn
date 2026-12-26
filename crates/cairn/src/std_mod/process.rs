use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use cairn_abi::enter_flags;
use cairn_rt::ring_enter;

use crate::error::{Error, Result};
use crate::rt::{try_with_runtime, with_runtime};

/// Captured output and exit status of a spawned child command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    pub status: i32,
    pub stdout: Vec<u8>,
}

/// Fluent builder for spawning child programs from `initrd` or `cairn-store`
/// over `cairn.proc.v1` (`PROC_SPAWN`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Command {
    program: String,
    args: Vec<String>,
    env: Vec<(String, String)>,
}

impl Command {
    /// Create a new [`Command`] configured to launch `program`.
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            env: Vec::new(),
        }
    }

    /// Append a single argument to pass to the child program.
    pub fn arg(&mut self, arg: impl Into<String>) -> &mut Self {
        self.args.push(arg.into());
        self
    }

    /// Append multiple arguments to pass to the child program.
    pub fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for a in args {
            self.args.push(a.into());
        }
        self
    }

    /// Set a scoped environment variable (`LaunchProp`) on the child program.
    pub fn env(&mut self, key: impl Into<String>, val: impl Into<String>) -> &mut Self {
        let k = key.into();
        let v = val.into();
        if let Some((_, existing)) = self.env.iter_mut().find(|(ek, _)| ek == &k) {
            *existing = v;
        } else {
            self.env.push((k, v));
        }
        self
    }

    /// Execute the child program, capturing its stdout and returning [`Output`].
    pub fn output(&self) -> Result<Output> {
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            let slot_size = proc.slab().slot_size() as usize;
            let mut buf = vec![0u8; slot_size];
            let arg_refs: Vec<&str> = self.args.iter().map(String::as_str).collect();
            let env_refs: Vec<(&str, &str)> = self
                .env
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let (status, n) = proc.proc_spawn(
                &mut rt.sys,
                &self.program,
                &arg_refs,
                &env_refs,
                &mut buf,
            )?;
            buf.truncate(n);
            Ok(Output {
                status,
                stdout: buf,
            })
        })
    }

    /// Execute the child program and return its exit status code.
    pub fn status(&self) -> Result<i32> {
        try_with_runtime(|rt| {
            let proc = rt
                .proc
                .as_mut()
                .ok_or(Error::NotAvailable("proc channel"))?;
            let arg_refs: Vec<&str> = self.args.iter().map(String::as_str).collect();
            let env_refs: Vec<(&str, &str)> = self
                .env
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let (status, _) =
                proc.proc_spawn(&mut rt.sys, &self.program, &arg_refs, &env_refs, &mut [])?;
            Ok(status)
        })
    }
}

/// Flush stdout, report `code` to the supervisor, and terminate cleanly.
pub fn exit(code: i32) -> ! {
    let _ = with_runtime(|rt| rt.exit(code as i64));
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_builder_collects_args_and_env() {
        let mut cmd = Command::new("stone");
        cmd.arg("ls")
            .args(["--sealed", "--limit", "5"])
            .env("THEME", "dark")
            .env("THEME", "nord");
        assert_eq!(cmd.program, "stone");
        assert_eq!(cmd.args, vec!["ls", "--sealed", "--limit", "5"]);
        assert_eq!(
            cmd.env,
            vec![(String::from("THEME"), String::from("nord"))]
        );
        assert!(matches!(cmd.output(), Err(Error::NotAvailable(_))));
        assert!(matches!(cmd.status(), Err(Error::NotAvailable(_))));
    }
}
