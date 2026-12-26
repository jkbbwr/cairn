//! `#![no_std]` ChaCha20 Cryptographically Secure Pseudo-Random Number Generator (CSPRNG).
//!
//! Seeded from available architectural hardware entropy (`RDSEED`/`RDRAND` on `x86_64`,
//! `RNDR` when `ID_AA64ISAR0_EL1.RNDR != 0` on `aarch64`), high-resolution monotonic
//! counters, and boot/KASLR/FDT parameters. Every request re-mixes fresh entropy and
//! performs fast key erasure (overwriting the 256-bit ChaCha20 key with newly generated
//! keystream material) for backtracking resistance.

#![allow(dead_code)]

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

struct IrqLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for IrqLock<T> {}
unsafe impl<T: Send> Send for IrqLock<T> {}

impl<T> IrqLock<T> {
    const fn new(val: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(val),
        }
    }

    #[inline]
    fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        loop {
            let saved = crate::arch::irq_save_disable();
            if self
                .locked
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                let res = f(unsafe { &mut *self.data.get() });
                self.locked.store(false, Ordering::Release);
                crate::arch::irq_restore(saved);
                return res;
            }
            crate::arch::irq_restore(saved);
            while self.locked.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        }
    }
}

struct ChaChaRng {
    initialized: bool,
    key: [u32; 8],
    nonce: [u32; 3],
    counter: u64,
}

impl ChaChaRng {
    const fn new() -> Self {
        Self {
            initialized: false,
            key: [0u32; 8],
            nonce: [0u32; 3],
            counter: 0,
        }
    }

    #[inline]
    fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(16);

        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(12);

        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(8);

        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(7);
    }

    /// Generates one 64-byte ChaCha20 block (20 rounds) from `(key, counter, nonce)`.
    fn block(&mut self) -> [u8; 64] {
        const CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];
        let ctr_lo = self.counter as u32;
        let ctr_hi = (self.counter >> 32) as u32;
        self.counter = self.counter.wrapping_add(1);

        let initial: [u32; 16] = [
            CONSTANTS[0],
            CONSTANTS[1],
            CONSTANTS[2],
            CONSTANTS[3],
            self.key[0],
            self.key[1],
            self.key[2],
            self.key[3],
            self.key[4],
            self.key[5],
            self.key[6],
            self.key[7],
            ctr_lo,
            self.nonce[0] ^ ctr_hi,
            self.nonce[1],
            self.nonce[2],
        ];
        let mut state = initial;

        for _ in 0..10 {
            // Column rounds
            Self::quarter_round(&mut state, 0, 4, 8, 12);
            Self::quarter_round(&mut state, 1, 5, 9, 13);
            Self::quarter_round(&mut state, 2, 6, 10, 14);
            Self::quarter_round(&mut state, 3, 7, 11, 15);
            // Diagonal rounds
            Self::quarter_round(&mut state, 0, 5, 10, 15);
            Self::quarter_round(&mut state, 1, 6, 11, 12);
            Self::quarter_round(&mut state, 2, 7, 8, 13);
            Self::quarter_round(&mut state, 3, 4, 9, 14);
        }

        let mut out = [0u8; 64];
        for i in 0..16 {
            let word = state[i].wrapping_add(initial[i]);
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    /// Mixes 256 bits of fresh entropy into the CSPRNG state and rotates the key via ChaCha20.
    fn mix_entropy(&mut self, ent: [u64; 4]) {
        for i in 0..4 {
            let lo = ent[i] as u32;
            let hi = (ent[i] >> 32) as u32;
            self.key[i * 2] ^= lo;
            self.key[i * 2 + 1] ^= hi;
        }
        self.nonce[0] ^= (ent[0].wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32) as u32;
        self.nonce[1] ^= (ent[1].wrapping_mul(0xBF58_476D_1CE4_E5B9) >> 32) as u32;
        self.nonce[2] ^= (ent[2].wrapping_mul(0x94D0_49BB_1331_11EB) >> 32) as u32;

        // Diffuse entropy through a full ChaCha20 block and replace key + nonce.
        let blk = self.block();
        for i in 0..8 {
            self.key[i] = u32::from_le_bytes([
                blk[i * 4],
                blk[i * 4 + 1],
                blk[i * 4 + 2],
                blk[i * 4 + 3],
            ]);
        }
        for i in 0..3 {
            let off = 32 + i * 4;
            self.nonce[i] = u32::from_le_bytes([blk[off], blk[off + 1], blk[off + 2], blk[off + 3]]);
        }
    }

    fn ensure_seeded(&mut self, extra_seed: u64) {
        if !self.initialized {
            let ent0 = collect_hw_entropy(extra_seed);
            self.mix_entropy(ent0);
            let ent1 = collect_hw_entropy(extra_seed.rotate_left(29) ^ 0xA076_1D64_78BD_642F);
            self.mix_entropy(ent1);
            self.initialized = true;
        } else if extra_seed != 0 {
            let ent = collect_hw_entropy(extra_seed);
            self.mix_entropy(ent);
        }
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        self.ensure_seeded(0);

        // Re-mix fresh runtime/hardware entropy on every request.
        let fresh = collect_hw_entropy(self.counter);
        self.mix_entropy(fresh);

        let mut offset = 0usize;
        while offset < dst.len() {
            let blk = self.block();
            let take = (dst.len() - offset).min(blk.len());
            dst[offset..offset + take].copy_from_slice(&blk[..take]);
            offset += take;
        }

        // Fast key erasure (forward secrecy / backtracking resistance).
        let rekey = self.block();
        for i in 0..8 {
            self.key[i] = u32::from_le_bytes([
                rekey[i * 4],
                rekey[i * 4 + 1],
                rekey[i * 4 + 2],
                rekey[i * 4 + 3],
            ]);
        }
        for i in 0..3 {
            let off = 32 + i * 4;
            self.nonce[i] = u32::from_le_bytes([
                rekey[off],
                rekey[off + 1],
                rekey[off + 2],
                rekey[off + 3],
            ]);
        }
    }
}

static GLOBAL_RNG: IrqLock<ChaChaRng> = IrqLock::new(ChaChaRng::new());

/// Collects architectural hardware entropy (`RDSEED`/`RDRAND`, `RNDR`) combined with
/// high-resolution timers, CPU ID, and stack address jitter.
#[inline]
fn collect_hw_entropy(salt: u64) -> [u64; 4] {
    let stack_probe: u64 = 0;
    let stack_addr = (&stack_probe as *const u64) as u64;
    let mono = crate::arch::monotonic_ns();
    let cpu_id = crate::arch::current_cpu().cpu_id as u64;
    let mut e0 = mono ^ salt.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    #[allow(unused_mut)]
    let mut e1 = stack_addr ^ (cpu_id.rotate_left(17)) ^ 0xD1B5_4A32_D192_ED03;
    let mut e2 = mono.rotate_left(31) ^ salt;
    #[allow(unused_mut)]
    let mut e3 = stack_addr.wrapping_mul(0xBF58_476D_1CE4_E5B9) ^ cpu_id;

    #[cfg(target_arch = "x86_64")]
    {
        let tsc = crate::arch::x86_64::smp::read_tsc();
        e0 ^= tsc;
        e2 ^= tsc.rotate_left(23);

        let (max_leaf, _, _, _) = crate::arch::x86_64::smp::cpuid(0, 0);
        let (_, _, ecx1, _) = crate::arch::x86_64::smp::cpuid(1, 0);
        let has_rdrand = (ecx1 & (1 << 30)) != 0;
        let has_rdseed = if max_leaf >= 7 {
            let (_, ebx7, _, _) = crate::arch::x86_64::smp::cpuid(7, 0);
            (ebx7 & (1 << 18)) != 0
        } else {
            false
        };

        if has_rdseed {
            if let Some(v) = x86_rdseed64() {
                e1 ^= v;
            }
            if let Some(v) = x86_rdseed64() {
                e3 ^= v;
            }
        }
        if has_rdrand {
            if let Some(v) = x86_rdrand64() {
                e0 ^= v;
            }
            if let Some(v) = x86_rdrand64() {
                e2 ^= v;
            }
        }
    }

    #[cfg(target_arch = "aarch64")]
    {
        let cnt: u64;
        let isar0: u64;
        unsafe {
            core::arch::asm!(
                "mrs {cnt}, cntvct_el0",
                "mrs {isar}, id_aa64isar0_el1",
                cnt = out(reg) cnt,
                isar = out(reg) isar0,
                options(nomem, nostack)
            );
        }
        e0 ^= cnt;
        e2 ^= cnt.rotate_left(19);

        // FEAT_RNG: ID_AA64ISAR0_EL1.RNDR [63:60] != 0
        if ((isar0 >> 60) & 0xF) != 0 {
            if let Some(v) = aarch64_rndr() {
                e1 ^= v;
            }
            if let Some(v) = aarch64_rndr() {
                e3 ^= v;
            }
        }
    }

    #[cfg(target_arch = "riscv64")]
    {
        let t = crate::arch::riscv64::cpu::rdtime();
        e0 ^= t;
        e2 ^= t.rotate_left(21);
    }

    [e0, e1, e2, e3]
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn x86_rdrand64() -> Option<u64> {
    for _ in 0..16 {
        let val: u64;
        let ok: u8;
        unsafe {
            core::arch::asm!(
                "rdrand {val}",
                "setc {ok}",
                val = out(reg) val,
                ok = out(reg_byte) ok,
                options(nomem, nostack)
            );
        }
        if ok != 0 {
            return Some(val);
        }
    }
    None
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn x86_rdseed64() -> Option<u64> {
    for _ in 0..16 {
        let val: u64;
        let ok: u8;
        unsafe {
            core::arch::asm!(
                "rdseed {val}",
                "setc {ok}",
                val = out(reg) val,
                ok = out(reg_byte) ok,
                options(nomem, nostack)
            );
        }
        if ok != 0 {
            return Some(val);
        }
    }
    None
}

#[cfg(target_arch = "aarch64")]
#[inline]
fn aarch64_rndr() -> Option<u64> {
    for _ in 0..8 {
        let val: u64;
        let ok: u64;
        unsafe {
            // S3_3_C2_C4_0 == RNDR; sets NZCV.Z=0 on valid entropy, Z=1 on failure.
            core::arch::asm!(
                "mrs {val}, s3_3_c2_c4_0",
                "cset {ok}, ne",
                val = out(reg) val,
                ok = out(reg) ok,
                options(nomem, nostack)
            );
        }
        if ok != 0 {
            return Some(val);
        }
    }
    None
}

/// Seeds the global kernel CSPRNG with boot-time entropy (KASLR/HHDM/FDT/RTC/hardware RNG).
pub fn init(boot_seed: u64) {
    GLOBAL_RNG.with(|rng| rng.ensure_seeded(boot_seed));
}

/// Fills `dst` with cryptographically strong pseudo-random bytes.
pub fn fill_bytes(dst: &mut [u8]) {
    if dst.is_empty() {
        return;
    }
    GLOBAL_RNG.with(|rng| rng.fill_bytes(dst));
}

/// Returns 64 bits of cryptographically strong pseudo-random output.
#[inline]
pub fn next_u64() -> u64 {
    let mut buf = [0u8; 8];
    fill_bytes(&mut buf);
    u64::from_le_bytes(buf)
}
