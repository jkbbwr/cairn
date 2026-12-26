use alloc::string::String;
use alloc::vec::Vec;

use cairn_abi::CapId;
use cairn_svc::{LAUNCH_FLAG_INTERACTIVE, LaunchGrant};

use crate::error::{Error, Result};
use crate::rt::{try_with_runtime, with_runtime};

/// Number of command-line arguments passed by the supervisor.
#[inline]
pub fn argc() -> usize {
    #[cfg(not(target_os = "none"))]
    if let Some(n) = crate::mock::with_active_mock(|m| m.args.len()) {
        return n;
    }
    with_runtime(|rt| rt.proc.as_ref().map(|p| p.argc()).unwrap_or(0)).unwrap_or(0)
}

/// Returns the `idx`-th command-line argument as an owned [`String`].
pub fn arg(idx: usize) -> Option<String> {
    #[cfg(not(target_os = "none"))]
    if let Some(v) = crate::mock::with_active_mock(|m| m.args.get(idx).cloned()) {
        return v;
    }
    with_runtime(|rt| {
        rt.proc
            .as_ref()
            .and_then(|p| p.arg(idx))
            .map(String::from)
    })
    .flatten()
}

/// Zero-allocation access to the `idx`-th command-line argument string slice.
pub fn with_arg<R>(idx: usize, f: impl FnOnce(&str) -> R) -> Option<R> {
    #[cfg(not(target_os = "none"))]
    {
        let mut f = Some(f);
        if let Some(res) = crate::mock::with_active_mock(|m| {
            m.args.get(idx).map(|s| (f.take().unwrap())(s.as_str()))
        }) {
            return res;
        }
        let f = f.unwrap();
        return with_runtime(|rt| rt.proc.as_ref().and_then(|p| p.arg(idx)).map(f)).flatten();
    }
    #[cfg(target_os = "none")]
    with_runtime(|rt| rt.proc.as_ref().and_then(|p| p.arg(idx)).map(f)).flatten()
}

/// Collect all command-line arguments into a `Vec<String>`.
pub fn args() -> Vec<String> {
    #[cfg(not(target_os = "none"))]
    if let Some(v) = crate::mock::with_active_mock(|m| m.args.clone()) {
        return v;
    }
    with_runtime(|rt| {
        let Some(p) = rt.proc.as_ref() else {
            return Vec::new();
        };
        let n = p.argc();
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            if let Some(s) = p.arg(i) {
                out.push(String::from(s));
            }
        }
        out
    })
    .unwrap_or_default()
}

/// Raw launch flags bitmask from the supervisor's `LaunchHeader`.
#[inline]
pub fn launch_flags() -> u32 {
    #[cfg(not(target_os = "none"))]
    if let Some(flags) = crate::mock::with_active_mock(|m| m.launch_flags) {
        return flags;
    }
    with_runtime(|rt| rt.proc.as_ref().map(|p| p.launch_flags()).unwrap_or(0)).unwrap_or(0)
}

/// True if the program was launched in an interactive terminal session.
#[inline]
pub fn is_interactive() -> bool {
    (launch_flags() & LAUNCH_FLAG_INTERACTIVE) != 0
}

/// Number of capability escrow grants pre-staged in the launch block.
#[inline]
pub fn grant_count() -> usize {
    with_runtime(|rt| rt.proc.as_ref().map(|p| p.grant_count()).unwrap_or(0)).unwrap_or(0)
}

/// Inspect the `idx`-th pre-staged [`LaunchGrant`] descriptor.
#[inline]
pub fn grant(idx: usize) -> Option<LaunchGrant> {
    with_runtime(|rt| rt.proc.as_ref().and_then(|p| p.grant(idx))).flatten()
}

/// Claim the `idx`-th pre-staged capability grant into `dst_slot` via `OP_CAP_RECV`.
pub fn claim_grant(idx: usize, dst_slot: CapId) -> Result<()> {
    try_with_runtime(|rt| {
        let ud = rt.alloc_ud();
        let proc = rt
            .proc
            .as_mut()
            .ok_or(Error::NotAvailable("proc channel"))?;
        let g = proc.grant(idx).ok_or(Error::Errno(cairn_abi::errno::ERR_INVAL))?;
        proc.claim_grant(&mut rt.sys, g, dst_slot, ud)?;
        Ok(())
    })
}

/// Typed value stored in a domain's explicit launch/runtime environment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnvValue {
    Str(String),
    Int(i64),
    Bool(bool),
    Cap(CapId),
}

impl EnvValue {
    #[inline]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    #[inline]
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(*v),
            Self::Str(s) => s.parse::<i64>().ok(),
            _ => None,
        }
    }

    #[inline]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(v) => Some(*v),
            Self::Str(s) if s == "true" || s == "1" => Some(true),
            Self::Str(s) if s == "false" || s == "0" => Some(false),
            _ => None,
        }
    }

    #[inline]
    pub const fn as_cap(&self) -> Option<CapId> {
        match self {
            Self::Cap(c) => Some(*c),
            _ => None,
        }
    }

    pub fn to_string_value(&self) -> String {
        match self {
            Self::Str(s) => s.clone(),
            Self::Int(v) => alloc::format!("{v}"),
            Self::Bool(b) => alloc::format!("{b}"),
            Self::Cap(c) => alloc::format!("@{}", c.raw()),
        }
    }
}

impl From<cairn_svc::proc::LaunchPropValue<'_>> for EnvValue {
    fn from(value: cairn_svc::proc::LaunchPropValue<'_>) -> Self {
        match value {
            cairn_svc::proc::LaunchPropValue::Str(s) => Self::Str(String::from(s)),
            cairn_svc::proc::LaunchPropValue::Int(v) => Self::Int(v),
            cairn_svc::proc::LaunchPropValue::Bool(b) => Self::Bool(b),
            cairn_svc::proc::LaunchPropValue::Cap(c) => Self::Cap(c),
        }
    }
}

impl From<&str> for EnvValue {
    #[inline]
    fn from(value: &str) -> Self {
        Self::Str(String::from(value))
    }
}

impl From<String> for EnvValue {
    #[inline]
    fn from(value: String) -> Self {
        Self::Str(value)
    }
}

impl From<i64> for EnvValue {
    #[inline]
    fn from(value: i64) -> Self {
        Self::Int(value)
    }
}

impl From<i32> for EnvValue {
    #[inline]
    fn from(value: i32) -> Self {
        Self::Int(i64::from(value))
    }
}

impl From<isize> for EnvValue {
    #[inline]
    fn from(value: isize) -> Self {
        Self::Int(value as i64)
    }
}

impl From<u32> for EnvValue {
    #[inline]
    fn from(value: u32) -> Self {
        Self::Int(i64::from(value))
    }
}

impl From<u64> for EnvValue {
    #[inline]
    fn from(value: u64) -> Self {
        match i64::try_from(value) {
            Ok(n) => Self::Int(n),
            Err(_) => Self::Str(alloc::format!("{value}")),
        }
    }
}

impl From<usize> for EnvValue {
    #[inline]
    fn from(value: usize) -> Self {
        Self::from(value as u64)
    }
}

impl From<bool> for EnvValue {
    #[inline]
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<CapId> for EnvValue {
    #[inline]
    fn from(value: CapId) -> Self {
        Self::Cap(value)
    }
}

impl core::fmt::Display for EnvValue {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Str(s) => f.write_str(s),
            Self::Int(v) => write!(f, "{v}"),
            Self::Bool(b) => write!(f, "{b}"),
            Self::Cap(c) => write!(f, "@{}", c.raw()),
        }
    }
}

/// Conversion trait powering generic [`var`] and [`var_or`] lookups.
///
/// Built-in implementations cover [`String`], [`EnvValue`], [`bool`], [`i64`], [`i32`],
/// [`isize`], [`u64`], [`u32`], [`usize`], and [`CapId`]. Applications can implement
/// `FromEnv` for their own config enums or newtypes as well.
pub trait FromEnv: Sized {
    fn from_env(value: &EnvValue) -> Option<Self>;
}

impl FromEnv for EnvValue {
    #[inline]
    fn from_env(value: &EnvValue) -> Option<Self> {
        Some(value.clone())
    }
}

impl FromEnv for String {
    #[inline]
    fn from_env(value: &EnvValue) -> Option<Self> {
        Some(value.to_string_value())
    }
}

impl FromEnv for bool {
    #[inline]
    fn from_env(value: &EnvValue) -> Option<Self> {
        value.as_bool()
    }
}

impl FromEnv for i64 {
    #[inline]
    fn from_env(value: &EnvValue) -> Option<Self> {
        value.as_int()
    }
}

impl FromEnv for i32 {
    #[inline]
    fn from_env(value: &EnvValue) -> Option<Self> {
        value.as_int().and_then(|v| i32::try_from(v).ok())
    }
}

impl FromEnv for isize {
    #[inline]
    fn from_env(value: &EnvValue) -> Option<Self> {
        value.as_int().and_then(|v| isize::try_from(v).ok())
    }
}

impl FromEnv for u64 {
    #[inline]
    fn from_env(value: &EnvValue) -> Option<Self> {
        match value {
            EnvValue::Int(v) => u64::try_from(*v).ok(),
            EnvValue::Str(s) => s.parse::<u64>().ok(),
            _ => None,
        }
    }
}

impl FromEnv for u32 {
    #[inline]
    fn from_env(value: &EnvValue) -> Option<Self> {
        u64::from_env(value).and_then(|v| u32::try_from(v).ok())
    }
}

impl FromEnv for usize {
    #[inline]
    fn from_env(value: &EnvValue) -> Option<Self> {
        u64::from_env(value).and_then(|v| usize::try_from(v).ok())
    }
}

impl FromEnv for CapId {
    #[inline]
    fn from_env(value: &EnvValue) -> Option<Self> {
        value.as_cap()
    }
}

/// Look up an environment variable by key and decode it as `T` (`None` if unset or incompatible).
///
/// Type inference handles most call sites without a turbofish:
/// ```ignore
/// let theme: Option<String> = env::var("THEME");
/// let tab = env::var::<usize>("TABSTOP").unwrap_or(4);
/// let broker = env::var::<CapId>("BROKER");
/// ```
pub fn var<T: FromEnv>(key: &str) -> Option<T> {
    #[cfg(not(target_os = "none"))]
    if let Some(val) = crate::mock::with_active_mock(|m| m.get_env(key)) {
        return val.and_then(|v| T::from_env(&v));
    }
    with_runtime(|rt| {
        rt.ensure_env_loaded();
        rt.env_entries
            .iter()
            .find(|(k, _)| k == key)
            .and_then(|(_, v)| T::from_env(v))
    })
    .flatten()
}

/// Look up an environment variable by key, falling back to `default` when unset or unparseable.
///
/// `T` is inferred directly from `default` (e.g. `env::var_or("TABSTOP", 4usize)`).
#[inline]
pub fn var_or<T: FromEnv>(key: &str, default: T) -> T {
    var(key).unwrap_or(default)
}

/// Return all `(key, value)` pairs currently set in this domain's environment.
pub fn vars() -> Vec<(String, EnvValue)> {
    #[cfg(not(target_os = "none"))]
    if let Some(v) = crate::mock::with_active_mock(|m| m.all_env()) {
        return v;
    }
    with_runtime(|rt| {
        rt.ensure_env_loaded();
        rt.env_entries.clone()
    })
    .unwrap_or_default()
}

/// Set or update an environment variable inside this domain (never inherited by children by default).
pub fn set_var(key: &str, value: impl Into<EnvValue>) {
    let val = value.into();
    #[cfg(not(target_os = "none"))]
    {
        let mut val_opt = Some(val);
        if crate::mock::with_active_mock(|m| m.set_env(key, val_opt.take().unwrap())).is_some() {
            return;
        }
        let val = val_opt.unwrap();
        let _ = with_runtime(|rt| {
            rt.ensure_env_loaded();
            if let Some((_, existing)) = rt.env_entries.iter_mut().find(|(k, _)| k == key) {
                *existing = val;
            } else {
                rt.env_entries.push((String::from(key), val));
            }
        });
        return;
    }
    #[cfg(target_os = "none")]
    let _ = with_runtime(|rt| {
        rt.ensure_env_loaded();
        if let Some((_, existing)) = rt.env_entries.iter_mut().find(|(k, _)| k == key) {
            *existing = val;
        } else {
            rt.env_entries.push((String::from(key), val));
        }
    });
}

/// Unset an environment variable inside this domain. Returns `true` if it existed.
pub fn remove_var(key: &str) -> bool {
    #[cfg(not(target_os = "none"))]
    if let Some(removed) = crate::mock::with_active_mock(|m| m.remove_env(key)) {
        return removed;
    }
    with_runtime(|rt| {
        rt.ensure_env_loaded();
        let before = rt.env_entries.len();
        rt.env_entries.retain(|(k, _)| k != key);
        rt.env_entries.len() != before
    })
    .unwrap_or(false)
}
