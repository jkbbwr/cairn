//! Built-in native loopback benchmark (`--bench-local`) and nanosecond profiler (`--profile`)
//! for `httpd`, built cleanly on `cairn::task::io` without polluting the HTTP server itself.

use alloc::rc::Rc;
use alloc::sync::Arc;
use core::cell::{Cell, RefCell};
use core::sync::atomic::{AtomicBool, Ordering};

use cairn::abi::errno;
use cairn::prelude::*;
use cairn::std::{io, net, thread, time};
use cairn::task::{self, AsyncTcpListener, AsyncTcpStream, Either};

use crate::http::{
    DEFAULT_INDEX_BODY, ParseOutcome, parse_http_request, write_entity_response_into,
};
use crate::{ServerState, handle_client};

async fn recv_http_response(
    stream: &mut AsyncTcpStream,
    buf: &mut Vec<u8>,
) -> cairn::Result<usize> {
    buf.clear();
    let mut header_end: Option<usize> = None;
    let mut content_len = 0usize;

    loop {
        if header_end.is_none()
            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let hend = pos + 4;
            header_end = Some(hend);
            if let Ok(hdr_str) = core::str::from_utf8(&buf[..pos]) {
                for line in hdr_str.split("\r\n").skip(1) {
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                        && let Ok(cl) = v.trim().parse::<usize>()
                    {
                        content_len = cl;
                    }
                }
            }
        }
        if let Some(hend) = header_end
            && buf.len() >= hend + content_len
        {
            return Ok(hend + content_len);
        }

        let old_len = buf.len();
        let read_chunk = match header_end {
            Some(hend) => (hend + content_len)
                .saturating_sub(old_len)
                .clamp(4096, 32 * 1024),
            None => 20 * 1024,
        };
        buf.resize(old_len + read_chunk, 0);
        match stream.read(&mut buf[old_len..]).await {
            Ok(0) => {
                buf.truncate(old_len);
                return match header_end {
                    Some(hend) => Ok(buf.len().saturating_sub(hend)),
                    None => Err(Error::Errno(errno::ERR_AGAIN)),
                };
            }
            Ok(n) => buf.truncate(old_len + n),
            Err(e) => {
                buf.truncate(old_len);
                return Err(e);
            }
        }
    }
}

pub(crate) async fn run_local_bench(
    port: u16,
    state: Arc<ServerState>,
    workers: usize,
) -> cairn::Result<()> {
    let stop = Arc::new(AtomicBool::new(false));
    let ready = Arc::new(AtomicBool::new(false));

    // When `--workers >= 2` is passed, run the HTTP server on a dedicated SMP VCore with its
    // own lock-free direct `net-svc` channel while VCore 0 drives the 4 concurrent clients.
    let server_vcore = if workers >= 2 {
        let stop_srv = stop.clone();
        let ready_srv = ready.clone();
        let state_srv = state.clone();
        Some(thread::spawn(move || {
            let _ = net::open_worker_channel();
            let Ok(listener) = AsyncTcpListener::bind(port) else {
                ready_srv.store(true, Ordering::Release);
                return;
            };
            ready_srv.store(true, Ordering::Release);
            task::block_on(async move {
                let stop_fut = async {
                    while !stop_srv.load(Ordering::Acquire) {
                        task::sleep_ms(1).await;
                    }
                };
                let mut stop_fut = core::pin::pin!(stop_fut);
                loop {
                    match task::select2(listener.accept(), stop_fut.as_mut()).await {
                        Either::Left(Ok((stream, ip, p))) => {
                            task::spawn(handle_client(stream, ip, p, state_srv.clone()));
                        }
                        Either::Left(Err(_)) => task::yield_now().await,
                        Either::Right(()) => break,
                    }
                }
            });
        }))
    } else {
        None
    };

    let server_task = if let Some(Ok(_)) = server_vcore.as_ref() {
        while !ready.load(Ordering::Acquire) {
            thread::yield_now();
        }
        None
    } else {
        let listener = AsyncTcpListener::bind(port)?;
        let stop_fb = stop.clone();
        let state_fb = state.clone();
        Some(task::spawn(async move {
            let stop_fut = async {
                while !stop_fb.load(Ordering::Acquire) {
                    task::sleep_ms(1).await;
                }
            };
            let mut stop_fut = core::pin::pin!(stop_fut);
            loop {
                match task::select2(listener.accept(), stop_fut.as_mut()).await {
                    Either::Left(Ok((stream, ip, p))) => {
                        task::spawn(handle_client(stream, ip, p, state_fb.clone()));
                    }
                    Either::Left(Err(_)) => task::yield_now().await,
                    Either::Right(()) => break,
                }
            }
        }))
    };

    let run_case = |label: &'static str,
                    req_bytes: &'static [u8],
                    iters_per_client: usize,
                    clients: usize,
                    keep_alive: bool| async move {
        let lats = Rc::new(RefCell::new(Vec::<u64>::with_capacity(
            iters_per_client * clients,
        )));
        let bytes_sum = Rc::new(Cell::new(0u64));
        let err_flag = Rc::new(Cell::new(false));

        let t0 = time::now_ns();
        let mut handles = Vec::with_capacity(clients);
        for _ in 0..clients {
            let lats_c = lats.clone();
            let bytes_c = bytes_sum.clone();
            let err_c = err_flag.clone();
            handles.push(task::spawn(async move {
                let mut resp_buf = Vec::with_capacity(20 * 1024);
                if keep_alive {
                    let Ok(mut cli) = AsyncTcpStream::connect(net::Ipv4Addr::LOCALHOST, port)
                    else {
                        err_c.set(true);
                        return;
                    };
                    for _ in 0..iters_per_client {
                        let s0 = time::now_ns();
                        if cli.write_all(req_bytes).await.is_err() {
                            err_c.set(true);
                            return;
                        }
                        match recv_http_response(&mut cli, &mut resp_buf).await {
                            Ok(n) => {
                                bytes_c.set(bytes_c.get() + n as u64);
                                lats_c.borrow_mut().push(time::now_ns().saturating_sub(s0));
                            }
                            Err(_) => {
                                err_c.set(true);
                                return;
                            }
                        }
                    }
                    let _ = cli.close();
                } else {
                    for _ in 0..iters_per_client {
                        let s0 = time::now_ns();
                        let Ok(mut cli) = AsyncTcpStream::connect(net::Ipv4Addr::LOCALHOST, port)
                        else {
                            err_c.set(true);
                            return;
                        };
                        if cli.write_all(req_bytes).await.is_err() {
                            err_c.set(true);
                            return;
                        }
                        match recv_http_response(&mut cli, &mut resp_buf).await {
                            Ok(n) => {
                                bytes_c.set(bytes_c.get() + n as u64);
                                let _ = cli.close();
                                lats_c.borrow_mut().push(time::now_ns().saturating_sub(s0));
                            }
                            Err(_) => {
                                err_c.set(true);
                                return;
                            }
                        }
                    }
                }
            }));
        }
        for h in handles {
            let _ = h.await;
        }
        if err_flag.get() {
            return Err(Error::Errno(errno::ERR_INVAL));
        }

        let elapsed_ns = time::now_ns().saturating_sub(t0).max(1);
        let mut lats_ns = lats.borrow_mut();
        let completed = lats_ns.len().max(1);
        lats_ns.sort_unstable();
        let p50_us = lats_ns[completed / 2] / 1_000;
        let p99_us = lats_ns[(completed * 99) / 100] / 1_000;
        let total_bytes = bytes_sum.get();
        let req_s_x10 = (completed as u128 * 10_000_000_000u128) / (elapsed_ns as u128);
        let mib_s_x100 = (total_bytes as u128 * 100_000_000_000u128)
            / ((elapsed_ns as u128) * 1_048_576u128);
        println!(
            "LOCAL-BENCH|{label}|req_s={}.{}|p50_ms={}.{:03}|p99_ms={}.{:03}|mib_s={}.{:02}|ok={completed}",
            req_s_x10 / 10,
            req_s_x10 % 10,
            p50_us / 1000,
            p50_us % 1000,
            p99_us / 1000,
            p99_us % 1000,
            mib_s_x100 / 100,
            mib_s_x100 % 100,
        );
        io::flush();
        Ok::<(), Error>(())
    };

    run_case(
        "Keep-Alive GET /",
        b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        400,
        4,
        true,
    )
    .await?;
    run_case(
        "Keep-Alive GET /bench/16k",
        b"GET /bench/16k HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        250,
        4,
        true,
    )
    .await?;
    run_case(
        "Conn:close GET /",
        b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        100,
        4,
        false,
    )
    .await?;

    stop.store(true, Ordering::Release);
    if let Some(Ok(h)) = server_vcore {
        let _ = h.join();
    }
    if let Some(t) = server_task {
        let _ = t.await;
    }
    Ok(())
}

pub(crate) async fn run_profile(port: u16, state: Arc<ServerState>) -> cairn::Result<()> {
    let raw_req =
        b"GET /bench/16k HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: oha/1.0\r\nAccept: */*\r\n\r\n";
    let mut wbuf = Vec::with_capacity(20 * 1024);
    let parse_iters: u64 = 10_000;

    let t0 = time::now_ns();
    for _ in 0..parse_iters {
        let parsed = match parse_http_request(core::hint::black_box(raw_req)) {
            ParseOutcome::Complete(p) => p,
            _ => unreachable!(),
        };
        core::hint::black_box(&parsed);
    }
    let parse_ns = time::now_ns().saturating_sub(t0) / parse_iters;

    let parsed_small = match parse_http_request(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n") {
        ParseOutcome::Complete(p) => p,
        _ => unreachable!(),
    };
    let parsed_16k = match parse_http_request(raw_req) {
        ParseOutcome::Complete(p) => p,
        _ => unreachable!(),
    };

    let t0 = time::now_ns();
    for _ in 0..parse_iters {
        let _ = write_entity_response_into(
            &mut wbuf,
            &parsed_small,
            "text/plain; charset=utf-8",
            DEFAULT_INDEX_BODY,
            Some(&state.index_etag),
            true,
        );
        core::hint::black_box(wbuf.len());
    }
    let fmt_small_ns = time::now_ns().saturating_sub(t0) / parse_iters;

    let fmt16_iters: u64 = 2_000;
    let t0 = time::now_ns();
    for _ in 0..fmt16_iters {
        let _ = write_entity_response_into(
            &mut wbuf,
            &parsed_16k,
            "text/plain; charset=utf-8",
            &state.bench_16k,
            Some(&state.bench_16k_etag),
            true,
        );
        core::hint::black_box(wbuf.len());
    }
    let fmt_16k_ns = time::now_ns().saturating_sub(t0) / fmt16_iters;

    let src_buf = alloc::vec![0x5Au8; 16 * 1024 + 16];
    let mut dst_buf = alloc::vec![0u8; 16 * 1024 + 16];
    let cp_iters: u64 = 5_000;
    let t0 = time::now_ns();
    for _ in 0..cp_iters {
        dst_buf[..16384].copy_from_slice(core::hint::black_box(&src_buf[..16384]));
        core::hint::black_box(dst_buf[0]);
    }
    let memcpy_aligned_ns = time::now_ns().saturating_sub(t0) / cp_iters;

    let t0 = time::now_ns();
    for _ in 0..cp_iters {
        dst_buf[3..16387].copy_from_slice(core::hint::black_box(&src_buf[..16384]));
        core::hint::black_box(dst_buf[3]);
    }
    let memcpy_unaligned_ns = time::now_ns().saturating_sub(t0) / cp_iters;

    let y_iters: u64 = 10_000;
    let t0 = time::now_ns();
    for _ in 0..y_iters {
        task::yield_now().await;
    }
    let yield_ns = time::now_ns().saturating_sub(t0) / y_iters;

    let listener = net::TcpListener::bind(port)?;
    let mut cli = net::TcpStream::connect(net::Ipv4Addr::LOCALHOST, port)?;
    let (mut srv, _, _) = listener.accept_timeout(0)?;

    let ipc_iters: u64 = 2_000;
    let mut rx = alloc::vec![0u8; 32 * 1024];
    let small_msg = b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";

    let (mut send_small_tot, mut recv_small_tot, mut eagain_tot) = (0u64, 0u64, 0u64);
    for _ in 0..ipc_iters {
        let a = time::now_ns();
        let _ = cli.write(small_msg)?;
        let b = time::now_ns();
        let _ = srv.try_read(&mut rx)?;
        let c = time::now_ns();
        let _ = srv.try_read(&mut rx);
        let d = time::now_ns();
        send_small_tot += b.saturating_sub(a);
        recv_small_tot += c.saturating_sub(b);
        eagain_tot += d.saturating_sub(c);
    }

    let (mut send_16k_tot, mut recv_16k_tot) = (0u64, 0u64);
    let ipc16_iters: u64 = 1_000;
    for _ in 0..ipc16_iters {
        let a = time::now_ns();
        let _ = srv.write(&wbuf)?;
        let b = time::now_ns();
        let _ = cli.try_read(&mut rx)?;
        let c = time::now_ns();
        send_16k_tot += b.saturating_sub(a);
        recv_16k_tot += c.saturating_sub(b);
    }

    let telem_before = cairn::std::sys::telemetry().ok();
    let t_burst0 = time::now_ns();
    for _ in 0..1_000u64 {
        let _ = cli.write(raw_req)?;
        let n = srv.try_read(&mut rx)?;
        let parsed = match parse_http_request(&rx[..n]) {
            ParseOutcome::Complete(p) => p,
            _ => unreachable!(),
        };
        let _ = write_entity_response_into(
            &mut wbuf,
            &parsed,
            "text/plain; charset=utf-8",
            &state.bench_16k,
            Some(&state.bench_16k_etag),
            true,
        );
        let _ = srv.write(&wbuf)?;
        let _ = cli.try_read(&mut rx)?;
    }
    let burst_ns = time::now_ns().saturating_sub(t_burst0);
    let telem_after = cairn::std::sys::telemetry().ok();

    let _ = cli.close();
    let _ = srv.close();

    println!("PROFILE|httparse_ns={parse_ns}");
    println!("PROFILE|fmt_small_ns={fmt_small_ns}");
    println!("PROFILE|fmt_16k_ns={fmt_16k_ns}");
    println!("PROFILE|memcpy_16k_aligned_ns={memcpy_aligned_ns}");
    println!("PROFILE|memcpy_16k_unaligned_ns={memcpy_unaligned_ns}");
    println!("PROFILE|executor_yield_ns={yield_ns}");
    println!("PROFILE|ipc_send_35b_ns={}", send_small_tot / ipc_iters);
    println!("PROFILE|ipc_recv_35b_ns={}", recv_small_tot / ipc_iters);
    println!("PROFILE|ipc_eagain_ns={}", eagain_tot / ipc_iters);
    println!("PROFILE|ipc_send_16k_ns={}", send_16k_tot / ipc16_iters);
    println!("PROFILE|ipc_recv_16k_ns={}", recv_16k_tot / ipc16_iters);
    println!(
        "PROFILE|e2e_16k_sync_ns={} ({} req/s, {} MiB/s)",
        burst_ns / 1_000,
        (1_000u128 * 1_000_000_000u128) / (burst_ns.max(1) as u128),
        (1_000u128 * 16_560u128 * 1_000_000_000u128) / ((burst_ns.max(1) as u128) * 1_048_576u128),
    );
    if let (Some(tb), Some(ta)) = (telem_before, telem_after) {
        let traps = ta.trap_total_count.saturating_sub(tb.trap_total_count);
        let sqops = ta.sqpoll_total_ops.saturating_sub(tb.sqpoll_total_ops);
        println!("PROFILE|burst_1000_traps={traps}|sqpoll_ops={sqops}");
        for i in 0..ta.cpus.len().min(4) {
            let u = ta.cpus[i].user_ticks.saturating_sub(tb.cpus[i].user_ticks) / 1000;
            let k = ta.cpus[i].kernel_ticks.saturating_sub(tb.cpus[i].kernel_ticks) / 1000;
            let sq = ta.cpus[i].sqpoll_ticks.saturating_sub(tb.cpus[i].sqpoll_ticks) / 1000;
            let id = ta.cpus[i].idle_ticks.saturating_sub(tb.cpus[i].idle_ticks) / 1000;
            println!("PROFILE|cpu{i}|user_us={u}|kern_us={k}|sqpoll_us={sq}|idle_us={id}");
        }
    }
    io::flush();
    Ok(())
}
