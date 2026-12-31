use super::executor::with_executor;
use super::*;
use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use cairn_abi::{CapId, errno};
use core::cell::RefCell;

use crate::error::Error;

async fn double_async(x: u32) -> u32 {
    yield_now().await;
    x * 2
}

async fn add_doubled(a: u32, b: u32) -> u32 {
    let da = double_async(a).await;
    let db = double_async(b).await;
    da + db
}

#[test]
fn block_on_nested_await() {
    let sum = block_on(async {
        let inner = add_doubled(7, 14).await;
        double_async(inner).await
    });
    assert_eq!(sum, 84);
}

#[test]
fn spawn_and_join_interleaving_via_yield_now() {
    let trace = Rc::new(RefCell::new(Vec::new()));
    let t1 = Rc::clone(&trace);
    let t2 = Rc::clone(&trace);

    let (r1, r2) = block_on(async move {
        let h1 = spawn(async move {
            t1.borrow_mut().push("A1");
            yield_now().await;
            t1.borrow_mut().push("A2");
            yield_now().await;
            t1.borrow_mut().push("A3");
            10u32
        });
        let h2 = spawn(async move {
            t2.borrow_mut().push("B1");
            yield_now().await;
            t2.borrow_mut().push("B2");
            yield_now().await;
            t2.borrow_mut().push("B3");
            32u32
        });
        let v1 = h1.await;
        let v2 = h2.await;
        (v1, v2)
    });

    assert_eq!(r1 + r2, 42);
    assert_eq!(
        *trace.borrow(),
        vec!["A1", "B1", "A2", "B2", "A3", "B3"]
    );
}

#[test]
fn detached_spawn_runs_in_background() {
    let done = Rc::new(RefCell::new(false));
    let done_bg = Rc::clone(&done);

    block_on(async move {
        // Drop JoinHandle immediately (detached background task).
        let _ = spawn(async move {
            yield_now().await;
            *done_bg.borrow_mut() = true;
        });
        yield_now().await;
        yield_now().await;
    });

    assert!(*done.borrow());
}

#[test]
fn join2_runs_concurrently_and_returns_both() {
    let log = Rc::new(RefCell::new(Vec::new()));
    let l1 = Rc::clone(&log);
    let l2 = Rc::clone(&log);

    let (a, b) = block_on(async move {
        join2(
            async move {
                l1.borrow_mut().push(1);
                yield_now().await;
                l1.borrow_mut().push(2);
                "left"
            },
            async move {
                l2.borrow_mut().push(10);
                yield_now().await;
                l2.borrow_mut().push(20);
                99usize
            },
        )
        .await
    });

    assert_eq!((a, b), ("left", 99));
    assert_eq!(*log.borrow(), vec![1, 10, 2, 20]);
}

#[test]
fn select2_returns_whichever_completes_first() {
    let left_win = block_on(async {
        select2(
            async {
                yield_now().await;
                "fast_left"
            },
            async {
                yield_now().await;
                yield_now().await;
                yield_now().await;
                "slow_right"
            },
        )
        .await
    });
    assert_eq!(left_win, Either::Left("fast_left"));

    let right_win = block_on(async {
        select2(
            async {
                sleep_ms(50).await;
                "slow_left"
            },
            async {
                sleep_ms(10).await;
                "fast_right"
            },
        )
        .await
    });
    assert_eq!(right_win, Either::Right("fast_right"));
}

#[test]
fn sleep_ms_orders_timers_deterministically() {
    let order = Rc::new(RefCell::new(Vec::new()));
    let o1 = Rc::clone(&order);
    let o2 = Rc::clone(&order);
    let o3 = Rc::clone(&order);

    block_on(async move {
        let h1 = spawn(async move {
            sleep_ms(30).await;
            o1.borrow_mut().push(30u64);
        });
        let h2 = spawn(async move {
            sleep_ms(10).await;
            o2.borrow_mut().push(10u64);
        });
        let h3 = spawn(async move {
            sleep_ms(20).await;
            o3.borrow_mut().push(20u64);
        });
        let _ = join2(h1, join2(h2, h3)).await;
    });

    assert_eq!(*order.borrow(), vec![10, 20, 30]);
}

#[test]
fn channel_producer_consumer_across_multiple_yields() {
    let received = block_on(async {
        let (tx1, mut rx) = channel::<u32>();
        let tx2 = tx1.clone();

        let p1 = spawn(async move {
            for v in [1u32, 3, 5] {
                tx1.send(v).await.expect("send p1");
                yield_now().await;
            }
        });

        let p2 = spawn(async move {
            for v in [2u32, 4, 6] {
                tx2.send(v).await.expect("send p2");
                yield_now().await;
            }
        });

        let consumer = spawn(async move {
            let mut out = Vec::new();
            while let Some(v) = rx.recv().await {
                out.push(v);
                yield_now().await;
            }
            out
        });

        let _ = join2(p1, p2).await;
        consumer.await
    });

    let mut sorted = received.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, vec![1, 2, 3, 4, 5, 6]);
}

#[test]
fn bounded_channel_backpressure_and_close() {
    let items = block_on(async {
        let (tx, mut rx) = bounded_channel::<u32>(2);

        let producer = spawn(async move {
            for v in 1..=5u32 {
                tx.send(v).await.expect("bounded send");
            }
        });

        let mut collected = Vec::new();
        while let Some(v) = rx.recv().await {
            collected.push(v);
            yield_now().await;
        }
        producer.await;
        collected
    });

    assert_eq!(items, vec![1, 2, 3, 4, 5]);
}

#[test]
fn wait_cap_and_timer_cancellation_cleanup() {
    let (bad_res, ok_res, sel_res) = block_on(async {
        let bad = wait_cap(CapId::INVALID).await;
        let good = wait_cap(CapId(7)).await;
        let sel = select2(sleep_ms(5_000), yield_now()).await;
        (bad, good, sel)
    });

    assert_eq!(bad_res, Err(Error::Errno(errno::ERR_BADCAP)));
    assert_eq!(ok_res, Ok(()));
    assert_eq!(sel_res, Either::Right(()));
    assert!(with_executor(|e| e.timers.is_empty() && e.cap_waits.is_empty()));
}

#[test]
fn join_macro_two_three_four_futures_interleaving() {
    // 0 and 1 branch edge cases.
    let (empty, single) = block_on(async {
        let e = crate::join!();
        let s = crate::join!(async {
            yield_now().await;
            7u8
        },);
        (e, s)
    });
    assert_eq!(empty, ());
    assert_eq!(single, (7u8,));

    // 2 branches interleaving across yield_now().
    let log2 = Rc::new(RefCell::new(Vec::new()));
    let l2a = Rc::clone(&log2);
    let l2b = Rc::clone(&log2);
    let res2 = block_on(async move {
        crate::join!(
            async move {
                l2a.borrow_mut().push("a1");
                yield_now().await;
                l2a.borrow_mut().push("a2");
                10u32
            },
            async move {
                l2b.borrow_mut().push("b1");
                yield_now().await;
                l2b.borrow_mut().push("b2");
                "two"
            },
        )
    });
    assert_eq!(res2, (10u32, "two"));
    assert_eq!(*log2.borrow(), vec!["a1", "b1", "a2", "b2"]);

    // 3 branches with heterogeneous output types and staggered yields.
    let log3 = Rc::new(RefCell::new(Vec::new()));
    let l3a = Rc::clone(&log3);
    let l3b = Rc::clone(&log3);
    let l3c = Rc::clone(&log3);
    let res3 = block_on(async move {
        crate::join!(
            async move {
                l3a.borrow_mut().push(1);
                yield_now().await;
                l3a.borrow_mut().push(4);
                100i32
            },
            async move {
                l3b.borrow_mut().push(2);
                yield_now().await;
                l3b.borrow_mut().push(5);
                yield_now().await;
                l3b.borrow_mut().push(7);
                true
            },
            async move {
                l3c.borrow_mut().push(3);
                yield_now().await;
                l3c.borrow_mut().push(6);
                "three"
            }
        )
    });
    assert_eq!(res3, (100i32, true, "three"));
    assert_eq!(*log3.borrow(), vec![1, 2, 3, 4, 5, 6, 7]);

    // 4 branches interleaving across multiple yields.
    let log4 = Rc::new(RefCell::new(Vec::new()));
    let a = Rc::clone(&log4);
    let b = Rc::clone(&log4);
    let c = Rc::clone(&log4);
    let d = Rc::clone(&log4);
    let res4 = block_on(async move {
        crate::join!(
            async move {
                a.borrow_mut().push(1);
                yield_now().await;
                a.borrow_mut().push(5);
                1u8
            },
            async move {
                b.borrow_mut().push(2);
                yield_now().await;
                b.borrow_mut().push(6);
                2u16
            },
            async move {
                c.borrow_mut().push(3);
                yield_now().await;
                c.borrow_mut().push(7);
                3u32
            },
            async move {
                d.borrow_mut().push(4);
                yield_now().await;
                d.borrow_mut().push(8);
                4u64
            },
        )
    });
    assert_eq!(res4, (1u8, 2u16, 3u32, 4u64));
    assert_eq!(*log4.borrow(), vec![1, 2, 3, 4, 5, 6, 7, 8]);
}

#[test]
fn select_macro_two_three_four_branches_and_drops_losers() {
    struct DropFlag(Rc<core::cell::Cell<bool>>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }

    // 2 branches: earliest wins, losing future is dropped BEFORE handler executes.
    let loser_dropped = Rc::new(core::cell::Cell::new(false));
    let ld = Rc::clone(&loser_dropped);
    let win2 = block_on(async move {
        let ld_check = Rc::clone(&ld);
        crate::select! {
            v = async {
                yield_now().await;
                42u32
            } => {
                assert!(ld_check.get(), "losing future must be dropped before handler runs");
                v + 1
            }
            _ = async move {
                let _guard = DropFlag(ld);
                sleep_ms(5_000).await;
                0u32
            } => 0u32,
        }
    });
    assert_eq!(win2, 43u32);
    assert!(loser_dropped.get());
    assert!(with_executor(|e| e.timers.is_empty()));

    // 3 branches: middle branch finishes earliest (mixed braced/unbraced syntax, optional commas).
    let win3 = block_on(async {
        crate::select! {
            _ = sleep_ms(100) => "slow_a",
            v = async {
                sleep_ms(10).await;
                "fast_b"
            } => {
                v
            }
            _ = sleep_ms(50) => "slow_c"
        }
    });
    assert_eq!(win3, "fast_b");
    assert!(with_executor(|e| e.timers.is_empty()));

    // 4 branches: 4th branch completes first and all 3 losing futures drop cleanly.
    let d1 = Rc::new(core::cell::Cell::new(false));
    let d2 = Rc::new(core::cell::Cell::new(false));
    let d3 = Rc::new(core::cell::Cell::new(false));
    let d1c = Rc::clone(&d1);
    let d2c = Rc::clone(&d2);
    let d3c = Rc::clone(&d3);
    let win4 = block_on(async move {
        crate::select! {
            _ = async move { let _g = DropFlag(d1c); sleep_ms(40).await; } => 1,
            _ = async move { let _g = DropFlag(d2c); sleep_ms(30).await; } => 2,
            _ = async move { let _g = DropFlag(d3c); sleep_ms(20).await; } => 3,
            val = async { sleep_ms(5).await; 400usize } => val + 4,
        }
    });
    assert_eq!(win4, 404);
    assert!(d1.get() && d2.get() && d3.get());
    assert!(with_executor(|e| e.timers.is_empty()));
}

#[test]
fn select_macro_pattern_destructuring_and_borrow_release() {
    #[derive(Debug, PartialEq, Eq)]
    struct Pair {
        left: u32,
        right: &'static str,
    }

    let mut counter = 10u32;
    let out = block_on(async {
        let res = crate::select! {
            (a, mut b) = async {
                yield_now().await;
                (3u32, 4u32)
            } => {
                b += a;
                counter += b;
                b
            }
            Pair { left, right } = async {
                sleep_ms(100).await;
                Pair { left: 1, right: "late" }
            } => {
                let _ = right;
                left
            }
        };

        let res2 = crate::select! {
            Pair { left, right } = async {
                Pair { left: counter, right: "ok" }
            } => (left, right),
            _ = sleep_ms(100) => (0, "timeout"),
        };
        (res, res2)
    });

    assert_eq!(out, (7, (17, "ok")));
}

#[test]
fn select_macro_races_sleep_ms_vs_channel_recv() {
    // Case 1: channel message arrives before timeout -> recv wins.
    let recv_won = block_on(async {
        let (tx, mut rx) = channel::<&'static str>();
        let _producer = spawn(async move {
            sleep_ms(10).await;
            let _ = tx.send("hello").await;
        });

        crate::select! {
            Some(msg) = rx.recv() => msg,
            _ = sleep_ms(100) => "timeout",
        }
    });
    assert_eq!(recv_won, "hello");
    assert!(with_executor(|e| e.timers.is_empty()));

    // Case 2: sender is slower than timeout -> sleep_ms wins, rx borrow released afterward.
    let (timeout_won, late_msg) = block_on(async {
        let (tx, mut rx) = channel::<&'static str>();
        let _producer = spawn(async move {
            sleep_ms(80).await;
            let _ = tx.send("late").await;
        });

        let first = crate::select! {
            msg = rx.recv() => msg.unwrap_or("closed"),
            _ = sleep_ms(15) => "timeout",
        };
        // Losing `rx.recv()` future was dropped, so `rx` can be used again immediately.
        let second = rx.recv().await;
        (first, second)
    });
    assert_eq!(timeout_won, "timeout");
    assert_eq!(late_msg, Some("late"));
    assert!(with_executor(|e| e.timers.is_empty()));
}

#[test]
fn select_macro_fair_rotation_prevents_starvation() {
    let counts = block_on(async {
        // Also verify 1-branch select! and prelude/task re-export paths.
        let single = crate::prelude::select! {
            v = async { 41u32 } => v + 1
        };
        assert_eq!(single, 42u32);
        let joined = crate::prelude::join!(core::future::ready(1u8), core::future::ready(2u8));
        assert_eq!(joined, (1u8, 2u8));

        let mut wins = [0usize; 3];
        for _ in 0..30 {
            let idx = crate::task::select! {
                _ = core::future::ready(()) => 0usize,
                _ = core::future::ready(()) => 1usize,
                _ = core::future::ready(()) => 2usize,
            };
            wins[idx] += 1;
        }
        wins
    });

    assert_eq!(counts.iter().sum::<usize>(), 30);
    assert!(
        counts.iter().all(|&c| c >= 6),
        "expected fair rotation without starvation, got {counts:?}"
    );
}

#[test]
fn collect_wait_caps_rotates_across_more_than_three_caps() {
    use core::pin::pin;
    use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

    fn noop_waker() -> Waker {
        const VT: RawWakerVTable = RawWakerVTable::new(
            |p| RawWaker::new(p, &VT),
            |_| {},
            |_| {},
            |_| {},
        );
        unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VT)) }
    }

    // Run inside `block_on` so the global executor is serialized with other host tests.
    block_on(async {
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);

        let mut f1 = pin!(wait_cap(CapId(10)));
        let mut f2 = pin!(wait_cap(CapId(11)));
        let mut f3 = pin!(wait_cap(CapId(12)));
        let mut f4 = pin!(wait_cap(CapId(13)));
        let mut f5 = pin!(wait_cap(CapId(14)));

        assert!(matches!(f1.as_mut().poll(&mut cx), Poll::Pending));
        assert!(matches!(f2.as_mut().poll(&mut cx), Poll::Pending));
        assert!(matches!(f3.as_mut().poll(&mut cx), Poll::Pending));
        assert!(matches!(f4.as_mut().poll(&mut cx), Poll::Pending));
        assert!(matches!(f5.as_mut().poll(&mut cx), Poll::Pending));

        let (batch1, n1, more1) = with_executor(|e| e.collect_wait_caps());
        let (batch2, n2, more2) = with_executor(|e| e.collect_wait_caps());
        assert_eq!(n1, 3);
        assert_eq!(n2, 3);
        assert!(more1 && more2);
        assert_eq!(batch1, [CapId(10), CapId(11), CapId(12)]);
        assert_eq!(batch2, [CapId(13), CapId(14), CapId(10)]);

        // Reserving 1 slot for `SELF_SYSTEM_RING` (`limit = 2`) rotates across 2 user caps
        // and reports `has_more = true` whenever >2 distinct caps are waiting.
        let (p1, pn1, pmore1) = with_executor(|e| e.collect_wait_caps_limit(2));
        let (p2, pn2, pmore2) = with_executor(|e| e.collect_wait_caps_limit(2));
        assert_eq!(pn1, 2);
        assert_eq!(pn2, 2);
        assert!(pmore1 && pmore2);
        assert_eq!(p1[2], CapId::INVALID);
        assert_eq!(p2[2], CapId::INVALID);

        // Drop all 5 WaitCap futures before exiting so executor cap_waits stays clean.
        drop((f1, f2, f3, f4, f5));
    });

    assert!(with_executor(|e| e.cap_waits.is_empty()));
}

#[test]
fn oneshot_send_recv_and_drop_semantics() {
    fn assert_send<T: Send>() {}
    assert_send::<oneshot::Sender<u32>>();
    assert_send::<oneshot::Receiver<u32>>();

    // 1. Send before await + try_recv transitions.
    let (tx, mut rx) = oneshot::channel::<u32>();
    assert_eq!(rx.try_recv(), Err(oneshot::TryRecvError::Empty));
    assert!(!tx.is_closed());
    assert_eq!(tx.send(123), Ok(()));
    assert_eq!(rx.try_recv(), Ok(123));
    assert_eq!(rx.try_recv(), Err(oneshot::TryRecvError::Closed));

    // 2. Receiver awaits before Sender sends.
    let val = block_on(async {
        let (tx, rx) = oneshot::channel::<&'static str>();
        let _sender = spawn(async move {
            yield_now().await;
            yield_now().await;
            assert_eq!(tx.send("hello-oneshot"), Ok(()));
        });
        rx.await
    });
    assert_eq!(val, Ok("hello-oneshot"));

    // 3. Dropping Sender without sending wakes Receiver with Err(RecvError).
    let dropped_tx = block_on(async {
        let (tx, rx) = oneshot::channel::<u64>();
        let _dropper = spawn(async move {
            yield_now().await;
            drop(tx);
        });
        rx.await
    });
    assert_eq!(dropped_tx, Err(oneshot::RecvError));

    // 4. Dropping Receiver causes Sender::send to return Err(val).
    let (tx, rx) = oneshot::channel::<u32>();
    drop(rx);
    assert!(tx.is_closed());
    assert_eq!(tx.send(77), Err(77));
}

#[test]
fn mpsc_multi_producer_backpressure_and_close() {
    fn assert_send<T: Send>() {}
    assert_send::<mpsc::Sender<u32>>();
    assert_send::<mpsc::Receiver<u32>>();

    // Multi-producer bounded channel with capacity 1 + backpressure + close on all senders dropped.
    let items = block_on(async {
        let (tx1, mut rx) = mpsc::channel::<u32>(1);
        let tx2 = tx1.clone();
        let tx3 = tx1.clone();

        // Fill capacity = 1 synchronously via try_send; second try_send must report Full.
        assert_eq!(tx1.try_send(100), Ok(()));
        assert_eq!(tx2.try_send(200), Err(mpsc::TrySendError::Full(200)));

        let p1 = spawn(async move {
            for v in [1u32, 2, 3] {
                tx1.send(v).await.expect("p1 send");
            }
        });
        let p2 = spawn(async move {
            for v in [10u32, 20, 30] {
                tx2.send(v).await.expect("p2 send");
            }
        });
        let p3 = spawn(async move {
            tx3.send(99).await.expect("p3 send");
        });

        let mut out = Vec::new();
        while let Some(v) = rx.recv().await {
            out.push(v);
            yield_now().await;
        }
        let _ = join2(p1, join2(p2, p3)).await;
        out
    });

    let mut sorted = items.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, vec![1, 2, 3, 10, 20, 30, 99, 100]);

    // Cancelling a parked sender in `select!` must not starve another parked sender.
    let after_cancel = block_on(async {
        let (tx, mut rx) = mpsc::channel::<u32>(1);
        assert_eq!(tx.try_send(1), Ok(()));

        let tx_cancel = tx.clone();
        let tx_keep = tx.clone();
        drop(tx);

        let canceller = spawn(async move {
            let _ = select2(tx_cancel.send(2), sleep_ms(5)).await;
        });
        let keeper = spawn(async move {
            tx_keep.send(3).await.expect("keeper send must succeed");
        });

        sleep_ms(10).await;
        let a = rx.recv().await;
        let b = rx.recv().await;
        let c = rx.recv().await;
        let _ = join2(canceller, keeper).await;
        (a, b, c)
    });
    assert_eq!(after_cancel, (Some(1), Some(3), None));

    // Dropping Receiver wakes blocked senders with SendError(val).
    let closed_err = block_on(async {
        let (tx, rx) = mpsc::channel::<u32>(1);
        assert_eq!(tx.try_send(1), Ok(()));
        let sender = spawn(async move { tx.send(2).await });
        yield_now().await;
        drop(rx);
        sender.await
    });
    assert_eq!(closed_err, Err(mpsc::SendError(2)));
}

#[test]
fn run_workers_single_worker_ok_and_err() {
    let ok = run_workers(0, |id| async move {
        assert_eq!(id, 0);
        yield_now().await;
        Ok(())
    });
    assert_eq!(ok, Ok(()));

    let err = run_workers(1, |id| async move {
        assert_eq!(id, 0);
        Err(Error::Errno(errno::ERR_INVAL))
    });
    assert_eq!(err, Err(Error::Errno(errno::ERR_INVAL)));
}

#[test]
fn cross_thread_oneshot_and_mpsc_between_executors() {
    let (mpsc_tx, mut mpsc_rx) = mpsc::channel::<u32>(4);
    let (done_tx, done_rx) = oneshot::channel::<u64>();
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    // Thread B: independent `block_on` executor receiving over bounded `mpsc`, replying via
    // `oneshot`, and then parking until woken by `shutdown_tx`.
    let worker = host_std::thread::spawn(move || {
        block_on(async move {
            let mut sum = 0u64;
            let mut count = 0u32;
            while let Some(v) = mpsc_rx.recv().await {
                sum += v as u64;
                count += 1;
            }
            assert_eq!(count, 100);
            assert_eq!(done_tx.send(sum), Ok(()));
            assert_eq!(shutdown_rx.await, Ok(()));
        });
    });

    // Thread A: independent `block_on` executor sending 100 items through a capacity-4 bounded
    // `mpsc` (heavy cross-thread backpressure), awaiting `done_rx`, and sending `shutdown_tx`.
    let total = block_on(async move {
        let tx_a = mpsc_tx.clone();
        let tx_b = mpsc_tx;

        let p1 = spawn(async move {
            for v in 1..=50u32 {
                tx_a.send(v).await.expect("cross-thread send p1");
            }
        });
        let p2 = spawn(async move {
            for v in 51..=100u32 {
                tx_b.send(v).await.expect("cross-thread send p2");
            }
        });
        let _ = join2(p1, p2).await;

        let sum = done_rx.await.expect("cross-thread oneshot reply");
        assert_eq!(shutdown_tx.send(()), Ok(()));
        sum
    });

    worker.join().expect("worker thread exited cleanly");
    assert_eq!(total, (1..=100u64).sum::<u64>());
}

#[test]
fn block_on_drop_with_pending_spawned_sleep_does_not_deadlock() {
    // When a spawned task holding a pending `Sleep` future is still alive as `block_on`
    // exits, `BlockOnGuard::drop` must drop task futures *outside* the executor spinlock
    // so `Sleep::drop` does not self-deadlock.
    let val = block_on(async {
        let _dangling = spawn(async {
            sleep_ms(60_000).await;
        });
        yield_now().await;
        42u32
    });
    assert_eq!(val, 42);
}
