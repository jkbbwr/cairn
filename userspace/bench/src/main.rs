#![no_std]
#![no_main]

//! Cairn OS Layer-0 native benchmark suite (`bench`).
//!
//! Emits machine-readable `BENCH|L0|<name>|<elapsed_us>|<metric>|<unit>|<checksum>`
//! lines so `scripts/bench-compare.sh` can compare Cairn L0, Cairn L1 (`cairn-libc`),
//! Cairn L2 (`linux-emu` running unmodified static Linux `musl`), and Native Host
//! side-by-side on the exact same Apple Silicon CPU (`-accel hvf -cpu host`).

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use core::hint::black_box;

use cairn::std::{env, sys, time};
use cairn_abi::{CapId, PAGE_SIZE, Sqe, cap_rights, opcode};
use cairn_crypto::{Sha256, aes256_gcm_open, aes256_gcm_seal, ed25519_public_key, ed25519_sign, ed25519_verify};

const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

#[inline]
fn fnv1a_bytes(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(FNV_PRIME);
    }
    h
}

#[inline]
fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn emit_bench(
    pretty: bool,
    layer: &str,
    name: &str,
    elapsed_ns: u64,
    metric: u64,
    unit: &str,
    checksum: u64,
) {
    let elapsed_us = (elapsed_ns / 1_000).max(1);
    if pretty {
        let elapsed_ms = elapsed_us / 1_000;
        let elapsed_frac = elapsed_us % 1_000;
        cairn::println!(
            "  \x1b[1;36m{name:<20}\x1b[0m  {:>5}.{elapsed_frac:03} ms  \x1b[1;32m{:>10}\x1b[0m {:<7}  \x1b[90m{checksum:016x}\x1b[0m",
            elapsed_ms,
            metric,
            unit
        );
    } else {
        cairn::println!(
            "BENCH|{layer}|{name}|{elapsed_us}|{metric}|{unit}|{checksum:016x}"
        );
    }
}

#[derive(Clone)]
struct KvRecord {
    score: u32,
    key: [u8; 16],
    key_len: u8,
    val: u64,
}

/// Identical workload to `bench/realworld_bench.c::bench_cpu_kv_parse_sort`:
/// generate 20,000 structured CSV/KV records, parse fields, heap-allocate, sort by
/// `(score desc, key asc)`, and compute an FNV-1a digest.
fn bench_cpu_kv_parse_sort(pretty: bool, layer: &str) {
    const N: usize = 20_000;
    let t0 = time::now_ns();

    let mut rng = 0x1234_5678_9abc_def0u64;
    let mut records: Vec<KvRecord> = Vec::with_capacity(N);
    let mut line_buf = [0u8; 64];

    for i in 0..N {
        let r = xorshift64(&mut rng);
        let score = (r & 0xFFFF) as u32;
        let val = (r >> 16) & 0xFFFF_FFFF;
        // Format deterministic line: "k<hex8>,s=<dec>,v=<dec>"
        let id_num = ((i as u32).wrapping_mul(2654435761)) ^ (score << 8);
        let len = format_kv_line(&mut line_buf, id_num, score, val);
        let rec = parse_kv_line(&line_buf[..len]);
        records.push(rec);
    }

    records.sort_unstable_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.key[..a.key_len as usize].cmp(&b.key[..b.key_len as usize]))
    });

    let mut hash = FNV_OFFSET;
    for rec in &records {
        hash = fnv1a_bytes(hash, &rec.key[..rec.key_len as usize]);
        hash = fnv1a_bytes(hash, &rec.score.to_le_bytes());
        hash = fnv1a_bytes(hash, &rec.val.to_le_bytes());
    }
    let dt = time::now_ns().saturating_sub(t0);
    let recs_per_sec = if dt > 0 {
        ((N as u128) * 1_000_000_000u128 / (dt as u128)) as u64
    } else {
        0
    };
    emit_bench(
        pretty,
        layer,
        "cpu_kv_parse_sort",
        dt,
        recs_per_sec,
        "rec/s",
        black_box(hash),
    );
}

#[inline]
fn write_hex8(dst: &mut [u8], v: u32) -> usize {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for i in 0..8 {
        dst[i] = HEX[((v >> ((7 - i) * 4)) & 0xF) as usize];
    }
    8
}

#[inline]
fn write_u64_dec(dst: &mut [u8], mut v: u64) -> usize {
    if v == 0 {
        dst[0] = b'0';
        return 1;
    }
    let mut tmp = [0u8; 20];
    let mut n = 0usize;
    while v > 0 {
        tmp[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    for i in 0..n {
        dst[i] = tmp[n - 1 - i];
    }
    n
}

fn format_kv_line(dst: &mut [u8; 64], id_num: u32, score: u32, val: u64) -> usize {
    let mut pos = 0;
    dst[pos] = b'k';
    pos += 1;
    pos += write_hex8(&mut dst[pos..], id_num);
    dst[pos..pos + 3].copy_from_slice(b",s=");
    pos += 3;
    pos += write_u64_dec(&mut dst[pos..], score as u64);
    dst[pos..pos + 3].copy_from_slice(b",v=");
    pos += 3;
    pos += write_u64_dec(&mut dst[pos..], val);
    pos
}

fn parse_u64_ascii(bytes: &[u8]) -> u64 {
    let mut out = 0u64;
    for &b in bytes {
        if b.is_ascii_digit() {
            out = out.wrapping_mul(10).wrapping_add((b - b'0') as u64);
        } else {
            break;
        }
    }
    out
}

fn parse_kv_line(line: &[u8]) -> KvRecord {
    let mut key = [0u8; 16];
    let mut key_len = 0usize;
    let mut i = 0usize;
    while i < line.len() && line[i] != b',' {
        if key_len < key.len() {
            key[key_len] = line[i];
            key_len += 1;
        }
        i += 1;
    }
    // skip ",s="
    let s_start = (i + 3).min(line.len());
    let mut j = s_start;
    while j < line.len() && line[j] != b',' {
        j += 1;
    }
    let score = parse_u64_ascii(&line[s_start..j]) as u32;
    let v_start = (j + 3).min(line.len());
    let val = parse_u64_ascii(&line[v_start..]);
    KvRecord {
        score,
        key,
        key_len: key_len as u8,
        val,
    }
}

/// Mixed-size heap allocation churn (10,000 alloc/grow/drop cycles).
fn bench_mem_alloc_churn(pretty: bool, layer: &str) {
    const ITERS: usize = 10_000;
    const SLOTS: usize = 64;
    let t0 = time::now_ns();
    let mut rng = 0xdead_beef_cafe_babeu64;
    let mut live: Vec<Vec<u8>> = (0..SLOTS).map(|_| Vec::new()).collect();
    let mut acc = 0u64;

    for i in 0..ITERS {
        let slot = i & (SLOTS - 1);
        let sz = 32 + ((xorshift64(&mut rng) as usize) & 2047);
        let mut buf = Vec::with_capacity(sz);
        buf.resize(sz, (i & 0xFF) as u8);
        // Simulate realloc/grow on every 4th iteration.
        if (i & 3) == 0 {
            buf.resize(sz + 512, ((i >> 2) & 0xFF) as u8);
        }
        acc = acc.wrapping_add(buf[0] as u64 + buf[buf.len() - 1] as u64);
        live[slot] = buf;
    }
    drop(live);

    let dt = time::now_ns().saturating_sub(t0);
    let ops_per_sec = if dt > 0 {
        ((ITERS as u128) * 1_000_000_000u128 / (dt as u128)) as u64
    } else {
        0
    };
    emit_bench(
        pretty,
        layer,
        "mem_alloc_churn",
        dt,
        ops_per_sec,
        "ops/s",
        black_box(acc),
    );
}

/// SHA-256 over 4 MiB in 4 KiB blocks.
fn bench_sha256_4mib(pretty: bool, layer: &str) {
    const BLOCKS: usize = 1024;
    const BLOCK_LEN: usize = 4096;
    let mut block = vec![0u8; BLOCK_LEN];
    for (i, b) in block.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(31).wrapping_add(17)) & 0xFF) as u8;
    }

    let t0 = time::now_ns();
    let mut hasher = Sha256::new();
    for i in 0..BLOCKS {
        block[0] = (i & 0xFF) as u8;
        block[1] = ((i >> 8) & 0xFF) as u8;
        hasher.update(black_box(&block));
    }
    let digest = hasher.finalize();
    let dt = time::now_ns().saturating_sub(t0);

    let mb_per_sec = if dt > 0 {
        ((BLOCKS * BLOCK_LEN) as u128 * 1_000_000_000u128 / (dt as u128) / (1024 * 1024)) as u64
    } else {
        0
    };
    let check = u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    emit_bench(
        pretty,
        layer,
        "sha256_4mib",
        dt,
        mb_per_sec,
        "MiB/s",
        black_box(check),
    );
}

/// 4 MiB demand-zero allocation + touching all 1,024 4 KiB pages.
fn bench_demand_zero_4mib(pretty: bool, layer: &str) {
    const BYTES: usize = 4 * 1024 * 1024;
    const PAGES: usize = BYTES / PAGE_SIZE;

    let t0 = time::now_ns();
    let mut buf = vec![0u8; BYTES];
    let mut sum = 0u64;
    for p in 0..PAGES {
        let off = p * PAGE_SIZE;
        buf[off] = (p & 0xFF) as u8;
        buf[off + PAGE_SIZE - 1] = ((p ^ 0x5A) & 0xFF) as u8;
        sum = sum.wrapping_add(buf[off] as u64 + buf[off + PAGE_SIZE - 1] as u64);
    }
    let dt = time::now_ns().saturating_sub(t0);
    let ns_per_page = dt / (PAGES as u64);
    emit_bench(
        pretty,
        layer,
        "demand_zero_4mib",
        dt,
        ns_per_page,
        "ns/pg",
        black_box(sum),
    );
}

/// 10,000x monotonic clock syscall (`OP_SYS_INFO(3)` via `ring_enter`).
fn bench_clock_syscall_10k(pretty: bool, layer: &str) {
    const ITERS: u64 = 10_000;
    let t0 = time::now_ns();
    let mut last = t0;
    for _ in 0..ITERS {
        last = black_box(time::now_ns());
    }
    let dt = time::now_ns().saturating_sub(t0);
    let ns_per_call = dt / ITERS;
    emit_bench(
        pretty,
        layer,
        "clock_syscall_10k",
        dt,
        ns_per_call,
        "ns/op",
        last & 0xFFFF,
    );
}

#[inline]
const fn make_sqe(op: u16, cap_or_grant: u32, user_data: u64, args: [u64; 4]) -> Sqe {
    Sqe {
        opcode: op,
        flags: 0,
        cap_or_grant,
        user_data,
        args,
        slab_slot: 0,
        slab_gen: 0,
        slot_idx: 0,
        slab_offset: 0,
        len: 0,
    }
}

/// 10,000x `OP_NOP` submitted in 32-SQE batches on `SystemRing` (ring batch amortization!).
fn bench_ring_batch_nop(pretty: bool, layer: &str) {
    const BATCHES: u64 = 320;
    const BATCH_SZ: u64 = 32;

    let t0 = time::now_ns();
    let ok = cairn::__rt::try_with_runtime(|rt| {
        let mut completed = 0u64;
        let mut ud = 0x7000_0000u64;
        for _ in 0..BATCHES {
            for _ in 0..BATCH_SZ {
                ud += 1;
                let sqe = Sqe::nop(ud);
                while rt.sys.push_sqe(sqe).is_err() {
                    let _ = rt.sys.submit();
                    let _ = rt.sys.drain_cq(|_| {
                        completed += 1;
                    });
                }
            }
            let _ = rt.sys.submit();
            let target = completed + BATCH_SZ;
            while completed < target {
                let _ = rt.sys.wait(1, 0);
                let _ = rt.sys.drain_cq(|_| {
                    completed += 1;
                });
            }
        }
        Ok(completed)
    });
    let dt = time::now_ns().saturating_sub(t0);
    let count = ok.unwrap_or(0);
    let ns_per_op = if count > 0 { dt / count } else { 0 };
    emit_bench(pretty, layer, "ring_batch_nop", dt, ns_per_op, "ns/op", count);
}

/// 256x kernel VMA auto-alloc `OP_MEM_ALLOC` + `OP_MEM_MAP(va=0)` + touch + `OP_MEM_UNMAP` + `OP_CAP_CLOSE`.
fn bench_auto_vma_map_256(pretty: bool, layer: &str) {
    const ITERS: u64 = 256;
    let t0 = time::now_ns();
    let acc = cairn::__rt::try_with_runtime(|rt| {
        let mut sum = 0u64;
        let mut ud = 0x7100_0000u64;
        for i in 0..ITERS {
            ud += 1;
            let alloc_cqe = rt
                .sys
                .submit_sync(make_sqe(
                    opcode::OP_MEM_ALLOC,
                    CapId::SELF_QUOTA.raw(),
                    ud,
                    [1, 0, 0, 0], // 1 page = 4 KiB
                ))
                .map_err(cairn::Error::from)?;
            if alloc_cqe.result < 0 {
                return Err(cairn::Error::from(alloc_cqe.result));
            }
            let mem_cap = CapId(alloc_cqe.result as u32);

            ud += 1;
            let map_cqe = rt
                .sys
                .submit_sync(make_sqe(
                    opcode::OP_MEM_MAP,
                    mem_cap.raw(),
                    ud,
                    [
                        CapId::SELF_DOMAIN.raw() as u64,
                        0, // va == 0 -> kernel VMA auto-allocator!
                        (cap_rights::READ | cap_rights::WRITE) as u64,
                        0,
                    ],
                ))
                .map_err(cairn::Error::from)?;
            if map_cqe.result < 0 {
                return Err(cairn::Error::from(map_cqe.result));
            }
            let va = map_cqe.aux64;
            sum = sum.wrapping_add((va >> 12) ^ i);

            ud += 1;
            let _ = rt.sys.submit_sync(make_sqe(
                opcode::OP_MEM_UNMAP,
                CapId::SELF_DOMAIN.raw(),
                ud,
                [va, PAGE_SIZE as u64, 0, 0],
            ));
            ud += 1;
            let _ = rt.sys.submit_sync(make_sqe(
                opcode::OP_CAP_CLOSE,
                mem_cap.raw(),
                ud,
                [0; 4],
            ));
        }
        Ok(sum)
    })
    .unwrap_or(0);
    let dt = time::now_ns().saturating_sub(t0);
    let ns_per_op = dt / ITERS;
    emit_bench(pretty, layer, "auto_vma_map_256", dt, ns_per_op, "ns/op", acc);
}

/// AES-256-GCM seal+open over 2 MiB + 50x Ed25519 sign/verify.
fn bench_crypto_suite(pretty: bool, layer: &str) {
    const BLOCKS: usize = 512;
    const BLOCK_LEN: usize = 4096;
    let key = [0x42u8; 32];
    let mut nonce = [0u8; 12];
    let aad = b"cairn-bench-aad";
    let pt = vec![0xA5u8; BLOCK_LEN];

    let t0 = time::now_ns();
    let mut acc = 0u64;
    for i in 0..BLOCKS {
        nonce[0..4].copy_from_slice(&(i as u32).to_le_bytes());
        let (ct, tag) = aes256_gcm_seal(&key, &nonce, aad, &pt);
        if let Ok(out) = aes256_gcm_open(&key, &nonce, aad, &ct, &tag) {
            acc = acc.wrapping_add(1 + out[0] as u64);
        }
    }
    let dt = time::now_ns().saturating_sub(t0);
    let mb_per_sec = if dt > 0 {
        ((BLOCKS * BLOCK_LEN * 2) as u128 * 1_000_000_000u128 / (dt as u128) / (1024 * 1024)) as u64
    } else {
        0
    };
    emit_bench(
        pretty,
        layer,
        "aes256_gcm_4mib",
        dt,
        mb_per_sec,
        "MiB/s",
        black_box(acc),
    );

    // Ed25519 verify benchmark (50x).
    let seed = [0x11u8; 32];
    let pk = ed25519_public_key(&seed);
    let msg = b"cairn-stone-v1 benchmark payload signature check";
    let sig = ed25519_sign(&seed, msg);
    let t1 = time::now_ns();
    let mut valid = 0u64;
    for _ in 0..50 {
        if ed25519_verify(&pk, msg, &sig) {
            valid += 1;
        }
    }
    let dt_ed = time::now_ns().saturating_sub(t1);
    let us_per_op = (dt_ed / 50 / 1_000).max(1);
    emit_bench(pretty, layer, "ed25519_verify_50", dt_ed, us_per_op, "us/op", valid);
}

#[cairn::main]
fn main() -> cairn::Result<()> {
    let args = env::args();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        cairn::println!("Usage: bench [--pretty] [--quick]");
        cairn::println!("  Default output emits machine-readable BENCH|L0|... lines.");
        cairn::println!("  --pretty  Render a human-readable ANSI table with CPU hwcap.");
        cairn::println!("  --quick   Skip AES-256-GCM and Ed25519 crypto benchmarks.");
        return Ok(());
    }

    let quick = args.iter().any(|a| a == "--quick");
    let pretty = args.iter().any(|a| a == "--pretty");
    let hwcap = sys::hwcap();
    let layer = "L0";

    if pretty {
        cairn::println!(
            "\x1b[1;37mCairn OS Layer-0 Benchmark Suite\x1b[0m  \x1b[90m(hwcap=0x{hwcap:016x})\x1b[0m"
        );
        cairn::println!(
            "  \x1b[1;37m{:<20}  {:>12}  {:>18}  {:<16}\x1b[0m",
            "BENCHMARK",
            "ELAPSED",
            "METRIC",
            "CHECKSUM"
        );
        cairn::println!(
            "  \x1b[90m------------------------------------------------------------------------\x1b[0m"
        );
    }

    bench_cpu_kv_parse_sort(pretty, layer);
    bench_mem_alloc_churn(pretty, layer);
    bench_sha256_4mib(pretty, layer);
    bench_demand_zero_4mib(pretty, layer);
    bench_clock_syscall_10k(pretty, layer);
    bench_ring_batch_nop(pretty, layer);
    bench_auto_vma_map_256(pretty, layer);
    if !quick {
        bench_crypto_suite(pretty, layer);
    }
    Ok(())
}
