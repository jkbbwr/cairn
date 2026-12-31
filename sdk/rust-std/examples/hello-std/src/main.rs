use std::cell::Cell;
use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{self, IsTerminal};
use std::net::UdpSocket;
use std::path::PathBuf;
use std::process;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

thread_local! {
    static TLS_TAG: Cell<u64> = const { Cell::new(0xCAFE) };
}

fn main() {
    let pid = process::id();
    let tty = io::stdout().is_terminal();
    println!(
        "[hello-std] boot ok (target_os={} pid={pid} tty={tty})",
        env::consts::OS
    );

    // 1. Arguments, environment variables, & paths
    let args: Vec<String> = env::args().collect();
    println!("[hello-std] argc={} args={:?}", args.len(), args);

    unsafe { env::set_var("CAIRN_STD_PROBE", "native-pal-ok") };
    let val = env::var("CAIRN_STD_PROBE").expect("CAIRN_STD_PROBE missing");
    assert_eq!(val, "native-pal-ok");
    let has_probe = env::vars().any(|(k, v)| k == "CAIRN_STD_PROBE" && v == "native-pal-ok");
    assert!(has_probe, "env::vars() did not return CAIRN_STD_PROBE");

    let joined = env::join_paths(["/ext4/bin", "/boot"]).expect("join_paths failed");
    let split: Vec<PathBuf> = env::split_paths(&joined).collect();
    assert_eq!(split, vec![PathBuf::from("/ext4/bin"), PathBuf::from("/boot")]);
    #[allow(deprecated)]
    let home = env::home_dir().expect("home_dir missing");
    println!(
        "[hello-std] env+paths ok: probe={val} home={} split={}",
        home.display(),
        split.len()
    );

    // 2. HashMap (exercises OP_RANDOM via std::sys::random::fill_bytes)
    let mut map = HashMap::new();
    for i in 0..8u32 {
        map.insert(format!("k{i}"), i * i);
    }
    assert_eq!(map.get("k7"), Some(&49));
    println!("[hello-std] hashmap ok: len={} k7={}", map.len(), map["k7"]);

    // 3. Monotonic & wall clock time
    let t0 = Instant::now();
    thread::sleep(Duration::from_millis(2));
    let elapsed_us = t0.elapsed().as_micros();
    let wall_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    println!("[hello-std] time ok: elapsed_us={elapsed_us} unix_secs={wall_secs}");

    // 4. Multi-VCore threads + Arc<Mutex<_>> + thread_local!
    let cpus = thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    TLS_TAG.set(0x1111);
    let shared = Arc::new(Mutex::new(0u64));
    let mut handles = Vec::new();
    for tid in 1..=3u64 {
        let s = Arc::clone(&shared);
        handles.push(thread::spawn(move || {
            let init_tls = TLS_TAG.get();
            assert_eq!(init_tls, 0xCAFE, "child thread did not get fresh TLS");
            TLS_TAG.set(0x2000 + tid);
            assert_eq!(TLS_TAG.get(), 0x2000 + tid);
            let mut guard = s.lock().unwrap();
            *guard += tid * 10;
            TLS_TAG.get()
        }));
    }
    let mut child_tags = Vec::new();
    for h in handles {
        child_tags.push(h.join().expect("thread join failed"));
    }
    assert_eq!(TLS_TAG.get(), 0x1111, "main thread TLS corrupted");
    let total = *shared.lock().unwrap();
    assert_eq!(total, 60);
    println!(
        "[hello-std] threads ok: cpus={cpus} mutex_sum={total} child_tags={child_tags:x?}"
    );

    // 5. Net timeout + UdpSocket::connect/peer_addr/try_clone
    let udp = UdpSocket::bind("0.0.0.0:45123").expect("udp bind failed");
    udp.set_read_timeout(Some(Duration::from_millis(5)))
        .expect("set_read_timeout failed");
    assert_eq!(udp.read_timeout().unwrap(), Some(Duration::from_millis(5)));
    udp.connect("127.0.0.1:45124").expect("udp connect failed");
    assert_eq!(udp.peer_addr().unwrap().port(), 45124);
    let _udp_clone = udp.try_clone().expect("udp try_clone failed");
    println!("[hello-std] net ok: udp peer={}", udp.peer_addr().unwrap());

    // 6. Filesystem read/dir probe
    let cwd = env::current_dir().unwrap_or_else(|_| "/".into());
    let dir_count = fs::read_dir("/")
        .map(|rd| rd.filter_map(Result::ok).count())
        .unwrap_or(0);
    println!("[hello-std] fs ok: cwd={} root_entries={dir_count}", cwd.display());

    println!("[hello-std] ALL CHECKS PASSED");
}
