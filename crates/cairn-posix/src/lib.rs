#![no_std]
#![forbid(unsafe_code)]
//! Cairn OS Level-1 `#![no_std]` + `alloc` userspace POSIX compatibility shim.
//!
//! 100% userspace with zero Ring-0 POSIX state: every POSIX `fd` maps to a per-domain
//! local handle table backed by delegated Cairn capabilities (`PosixMount`, `PosixClock`,
//! in-domain pipes, console streams, and tracked anonymous memory regions).

extern crate alloc;

pub mod env;
pub mod errno;
pub mod mount;
pub mod socket;

pub use env::{MAX_FDS, PIPE_BUF_SIZE, PosixEnv};
pub use errno::*;
pub use mount::{MemMount, PosixClock, PosixMount, VirtualClock, confine_path};
pub use socket::{
    AF_INET, EADDRINUSE, EAFNOSUPPORT, ECONNREFUSED, EDESTADDRREQ, EISCONN, ENOTCONN, ENOTSOCK,
    EOPNOTSUPP, EPROTONOSUPPORT, IPPROTO_IP, IPPROTO_TCP, IPPROTO_UDP, LoopbackNetBackend,
    MAX_SOCKETS, PosixNetBackend, SOCK_DGRAM, SOCK_STREAM, SockAddrIn, SocketTable,
};

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    fn new_env() -> PosixEnv<MemMount, VirtualClock> {
        PosixEnv::new(MemMount::new(), VirtualClock::new(0))
    }

    #[test]
    fn open_write_lseek_read_pread_pwrite_roundtrip() {
        let mut env = new_env();

        // Missing file without O_CREAT -> ENOENT.
        assert_eq!(env.open("/hello.txt", O_RDONLY, 0), Err(ENOENT));

        // Create and write.
        let fd = env
            .open("/hello.txt", O_RDWR | O_CREAT | O_EXCL, 0o644)
            .expect("create hello.txt");
        assert_eq!(fd, 3);
        assert_eq!(
            env.open("/hello.txt", O_RDWR | O_CREAT | O_EXCL, 0o644),
            Err(EEXIST)
        );

        assert_eq!(env.write(fd, b"hello world"), Ok(11));
        assert_eq!(env.lseek(fd, 0, SEEK_CUR), Ok(11));
        assert_eq!(env.lseek(fd, -1, SEEK_SET), Err(EINVAL));

        // Seek back and read.
        assert_eq!(env.lseek(fd, 0, SEEK_SET), Ok(0));
        let mut buf = [0u8; 32];
        let n = env.read(fd, &mut buf).expect("read");
        assert_eq!(n, 11);
        assert_eq!(&buf[..n], b"hello world");

        // pwrite/pread must not alter the file descriptor offset.
        assert_eq!(env.lseek(fd, 2, SEEK_SET), Ok(2));
        assert_eq!(env.pwrite(fd, b"CAIRN", 6), Ok(5));
        assert_eq!(env.lseek(fd, 0, SEEK_CUR), Ok(2));

        let mut pbuf = [0u8; 11];
        assert_eq!(env.pread(fd, &mut pbuf, 0), Ok(11));
        assert_eq!(&pbuf, b"hello CAIRN");
        assert_eq!(env.lseek(fd, 0, SEEK_CUR), Ok(2));

        // SEEK_END + sparse write.
        assert_eq!(env.lseek(fd, 0, SEEK_END), Ok(11));
        assert_eq!(env.pwrite(fd, b"!", 13), Ok(1));
        let st = env.fstat(fd).expect("fstat");
        assert!(st.is_file());
        assert_eq!(st.st_size, 14);

        let mut tail = [0u8; 3];
        assert_eq!(env.pread(fd, &mut tail, 11), Ok(3));
        assert_eq!(&tail, b"\0\0!");

        // O_APPEND always appends to EOF; O_TRUNC resets file length.
        let afd = env.open("/hello.txt", O_WRONLY | O_APPEND, 0).expect("append open");
        assert_eq!(env.write(afd, b"end"), Ok(3));
        assert_eq!(env.fstat(afd).unwrap().st_size, 17);
        assert_eq!(env.read(afd, &mut tail), Err(EBADF));
        env.close(afd).unwrap();

        let tfd = env.open("/hello.txt", O_RDWR | O_TRUNC, 0).expect("trunc open");
        assert_eq!(env.fstat(tfd).unwrap().st_size, 0);
        env.close(tfd).unwrap();
        env.close(fd).unwrap();
    }

    #[test]
    fn openat_and_strict_dotdot_escape_confinement() {
        let mut env = new_env();
        env.mkdir("/sandbox", 0o755).unwrap();
        env.mkdir("/sandbox/nested", 0o755).unwrap();

        // Place a secret outside /sandbox and a file inside /sandbox/nested.
        let sfd = env.open("/secret.txt", O_WRONLY | O_CREAT, 0o600).unwrap();
        env.write(sfd, b"top-secret").unwrap();
        env.close(sfd).unwrap();

        let nfd = env
            .open("/sandbox/nested/data.txt", O_WRONLY | O_CREAT, 0o644)
            .unwrap();
        env.write(nfd, b"inside").unwrap();
        env.close(nfd).unwrap();

        // Direct confine_path checks.
        assert_eq!(confine_path("/", "a//b/./c/../d"), Ok("/a/b/d".into()));
        assert_eq!(confine_path("/sandbox", "../../etc/passwd"), Err(EACCES));
        assert_eq!(confine_path("/", "/../etc/passwd"), Err(EACCES));
        assert_eq!(confine_path("/sandbox", ""), Err(ENOENT));

        // Escaping mount root via open/stat/chdir must fail with EACCES.
        assert_eq!(env.open("../../etc/passwd", O_RDONLY, 0), Err(EACCES));
        assert_eq!(env.stat("/../../etc/passwd"), Err(EACCES));
        assert_eq!(env.chdir("/.."), Err(EACCES));

        // Open /sandbox as a capability dirfd.
        let dirfd = env.open("/sandbox", O_RDONLY | O_DIRECTORY, 0).unwrap();

        // Legitimate relative lookup with internal `.` and `..` staying inside dirfd works.
        let ok_fd = env
            .openat(dirfd, "./nested//../nested/data.txt", O_RDONLY, 0)
            .expect("confined openat");
        let mut out = [0u8; 16];
        let n = env.read(ok_fd, &mut out).unwrap();
        assert_eq!(&out[..n], b"inside");
        env.close(ok_fd).unwrap();

        // Attempting to escape dirfd via `..` or absolute path fails with EACCES!
        assert_eq!(env.openat(dirfd, "../secret.txt", O_RDONLY, 0), Err(EACCES));
        assert_eq!(
            env.openat(dirfd, "nested/../../secret.txt", O_RDONLY, 0),
            Err(EACCES)
        );
        assert_eq!(env.openat(dirfd, "/secret.txt", O_RDONLY, 0), Err(EACCES));

        // openat on a non-directory fd returns ENOTDIR.
        let file_fd = env.open("/secret.txt", O_RDONLY, 0).unwrap();
        assert_eq!(env.openat(file_fd, "child", O_RDONLY, 0), Err(ENOTDIR));
        env.close(file_fd).unwrap();
        env.close(dirfd).unwrap();
    }

    #[test]
    fn mkdir_readdir_stat_unlink_and_chdir() {
        let mut env = new_env();
        assert_eq!(env.getcwd(), "/");

        env.mkdir("/work", 0o755).unwrap();
        assert_eq!(env.mkdir("/work", 0o755), Err(EEXIST));
        env.chdir("/work").unwrap();
        assert_eq!(env.getcwd(), "/work");

        env.mkdir("sub", 0o755).unwrap();
        let f1 = env.open("alpha.txt", O_WRONLY | O_CREAT, 0o644).unwrap();
        env.write(f1, b"abc").unwrap();
        env.close(f1).unwrap();

        // Cannot chdir into a regular file.
        assert_eq!(env.chdir("alpha.txt"), Err(ENOTDIR));

        // stat and readdir.
        let st_dir = env.stat("/work").unwrap();
        assert!(st_dir.is_dir());
        let st_file = env.stat("./alpha.txt").unwrap();
        assert!(st_file.is_file());
        assert_eq!(st_file.st_size, 3);

        let dirfd = env.open(".", O_RDONLY | O_DIRECTORY, 0).unwrap();
        let entries = env.readdir(dirfd).unwrap();
        let names: Vec<(&str, bool)> = entries
            .iter()
            .map(|e| (e.d_name.as_str(), e.is_dir))
            .collect();
        assert_eq!(names, vec![("alpha.txt", false), ("sub", true)]);
        env.close(dirfd).unwrap();

        // Cannot unlink non-empty directory; can unlink file then empty directory.
        assert_eq!(env.unlink("/work"), Err(ENOTEMPTY));
        env.unlink("alpha.txt").unwrap();
        assert_eq!(env.stat("/work/alpha.txt"), Err(ENOENT));
        env.unlink("sub").unwrap();
        env.chdir("..").unwrap();
        assert_eq!(env.getcwd(), "/");
        env.unlink("/work").unwrap();
        assert_eq!(env.stat("/work"), Err(ENOENT));
    }

    #[test]
    fn pipe_read_write_eof_epipe_and_poll() {
        let mut env = new_env();
        let (rfd, wfd) = env.pipe().expect("pipe");

        assert!(env.fstat(rfd).unwrap().is_fifo());
        assert_eq!(env.lseek(rfd, 0, SEEK_SET), Err(ESPIPE));

        // Empty pipe with open writer: read -> EAGAIN; poll -> writer ready, reader not ready.
        let mut buf = [0u8; 16];
        assert_eq!(env.read(rfd, &mut buf), Err(EAGAIN));

        let mut pfds = [
            PollFd {
                fd: rfd,
                events: POLLIN,
                revents: 0,
            },
            PollFd {
                fd: wfd,
                events: POLLOUT,
                revents: 0,
            },
            PollFd {
                fd: 99,
                events: POLLIN,
                revents: 0,
            },
        ];
        assert_eq!(env.poll(&mut pfds, 0), Ok(2));
        assert_eq!(pfds[0].revents, 0);
        assert_eq!(pfds[1].revents, POLLOUT);
        assert_eq!(pfds[2].revents, POLLNVAL);

        // Write into pipe, verify poll sees POLLIN, then read.
        assert_eq!(env.write(wfd, b"ping"), Ok(4));
        let mut rpoll = [PollFd {
            fd: rfd,
            events: POLLIN,
            revents: 0,
        }];
        assert_eq!(env.poll(&mut rpoll, 0), Ok(1));
        assert_eq!(rpoll[0].revents, POLLIN);

        let n = env.read(rfd, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"ping");

        // Exercise ring buffer wraparound and full-buffer EAGAIN backpressure.
        let chunk = vec![0xA5u8; 3000];
        assert_eq!(env.write(wfd, &chunk), Ok(3000));
        let mut sink = vec![0u8; 2000];
        assert_eq!(env.read(rfd, &mut sink), Ok(2000));
        assert!(sink.iter().all(|&b| b == 0xA5));

        let wrap_chunk = vec![0x5Au8; 3096];
        assert_eq!(env.write(wfd, &wrap_chunk), Ok(3096));
        // Pipe is now completely full (1000 + 3096 = 4096 bytes).
        assert_eq!(env.write(wfd, b"x"), Err(EAGAIN));
        let mut drained = vec![0u8; PIPE_BUF_SIZE];
        assert_eq!(env.read(rfd, &mut drained), Ok(PIPE_BUF_SIZE));
        assert!(drained[..1000].iter().all(|&b| b == 0xA5));
        assert!(drained[1000..].iter().all(|&b| b == 0x5A));

        // Close write end -> reader gets POLLHUP and EOF (Ok(0)).
        env.close(wfd).unwrap();
        assert_eq!(env.poll(&mut rpoll, 0), Ok(1));
        assert_eq!(rpoll[0].revents, POLLHUP);
        assert_eq!(env.read(rfd, &mut buf), Ok(0));
        env.close(rfd).unwrap();

        // Second pipe: close read end -> writer gets POLLERR and EPIPE.
        let (r2, w2) = env.pipe().unwrap();
        env.close(r2).unwrap();
        let mut wpoll = [PollFd {
            fd: w2,
            events: POLLOUT,
            revents: 0,
        }];
        assert_eq!(env.poll(&mut wpoll, 0), Ok(1));
        assert_eq!(wpoll[0].revents, POLLERR);
        assert_eq!(env.write(w2, b"boom"), Err(EPIPE));
        env.close(w2).unwrap();
    }

    #[test]
    fn dup_dup2_and_fd_isolation() {
        let mut env = new_env();

        // Console capture via fd 1 and fd 2.
        assert_eq!(env.write(1, b"out:"), Ok(4));
        assert_eq!(env.write(2, b"err"), Ok(3));
        assert_eq!(env.take_stdout(), b"out:err");
        assert_eq!(env.take_stdout(), b"");

        // Two separate opens have isolated file offsets; dup shares the open file description.
        let f1 = env.open("/shared.txt", O_RDWR | O_CREAT, 0o644).unwrap();
        env.write(f1, b"abcdef").unwrap();
        env.lseek(f1, 0, SEEK_SET).unwrap();

        let f1_dup = env.dup(f1).unwrap();
        assert_ne!(f1, f1_dup);

        let f2 = env.open("/shared.txt", O_RDONLY, 0).unwrap();

        let mut b2 = [0u8; 2];
        assert_eq!(env.read(f1, &mut b2), Ok(2));
        assert_eq!(&b2, b"ab");

        // f1_dup observes the advanced shared offset ("cd"), while f2 stays isolated at 0 ("ab").
        assert_eq!(env.read(f1_dup, &mut b2), Ok(2));
        assert_eq!(&b2, b"cd");
        assert_eq!(env.read(f2, &mut b2), Ok(2));
        assert_eq!(&b2, b"ab");

        // Closing f1 leaves f1_dup open and valid.
        env.close(f1).unwrap();
        assert_eq!(env.read(f1, &mut b2), Err(EBADF));
        assert_eq!(env.read(f1_dup, &mut b2), Ok(2));
        assert_eq!(&b2, b"ef");

        // dup2 onto stdout (fd 1) redirects writes into a pipe, keeping pipe alive across close.
        let (pr, pw) = env.pipe().unwrap();
        assert_eq!(env.dup2(pw, 1), Ok(1));
        env.close(pw).unwrap();
        assert_eq!(env.write(1, b"redirected"), Ok(10));
        let mut out = [0u8; 16];
        let n = env.read(pr, &mut out).unwrap();
        assert_eq!(&out[..n], b"redirected");
        env.close(1).unwrap();
        assert_eq!(env.read(pr, &mut out), Ok(0));

        env.close(pr).unwrap();
        env.close(f1_dup).unwrap();
        env.close(f2).unwrap();
    }

    #[test]
    fn mmap_anon_and_clock_gettime() {
        let mut env = new_env();

        // Anonymous mmap respects length, zero-init, and prot flags.
        assert_eq!(env.mmap_anon(0, PROT_READ | PROT_WRITE), Err(EINVAL));
        let rw_id = env.mmap_anon(4096, PROT_READ | PROT_WRITE).unwrap();
        assert!(env.mmap_slice(rw_id).unwrap().iter().all(|&b| b == 0));
        env.mmap_slice_mut(rw_id).unwrap()[0..4].copy_from_slice(b"CRN!");
        assert_eq!(&env.mmap_slice(rw_id).unwrap()[0..4], b"CRN!");

        let ro_id = env.mmap_anon(64, PROT_READ).unwrap();
        assert_eq!(env.mmap_slice_mut(ro_id), Err(EACCES));
        assert_eq!(env.mmap_slice(ro_id).unwrap().len(), 64);

        let none_id = env.mmap_anon(64, PROT_NONE).unwrap();
        assert_eq!(env.mmap_slice(none_id), Err(EACCES));
        assert_eq!(env.mmap_slice_mut(none_id), Err(EACCES));

        env.munmap(rw_id).unwrap();
        assert_eq!(env.mmap_slice(rw_id), Err(EINVAL));
        assert_eq!(env.munmap(rw_id), Err(EINVAL));
        env.munmap(ro_id).unwrap();
        env.munmap(none_id).unwrap();

        // Clock gettime and Cairn errno mapping.
        env.clock_mut().set(3_500_000_042);
        assert_eq!(
            env.clock_gettime(CLOCK_MONOTONIC),
            Ok(Timespec {
                tv_sec: 3,
                tv_nsec: 500_000_042
            })
        );
        env.clock_mut().advance(1_500_000_000);
        assert_eq!(
            env.clock_gettime(CLOCK_REALTIME),
            Ok(Timespec {
                tv_sec: 5,
                tv_nsec: 42
            })
        );
        assert_eq!(env.clock_gettime(99), Err(EINVAL));

        assert_eq!(from_cairn_errno(cairn_abi::errno::OK), 0);
        assert_eq!(from_cairn_errno(cairn_abi::errno::ERR_PERM), EPERM);
        assert_eq!(from_cairn_errno(cairn_abi::errno::ERR_BADCAP), EBADF);
        assert_eq!(from_cairn_errno(cairn_abi::errno::ERR_REVOKED), EACCES);
        assert_eq!(from_cairn_errno(cairn_abi::errno::ERR_NOMEM), ENOMEM);
        assert_eq!(from_cairn_errno(cairn_abi::errno::ERR_QUOTA), ENOSPC);
        assert_eq!(from_cairn_errno(cairn_abi::errno::ERR_AGAIN), EAGAIN);
        assert_eq!(from_cairn_errno(cairn_abi::errno::ERR_NOSYS), ENOSYS);
    }

    #[test]
    fn posix_socket_table_udp_loopback() {
        let mut socks = SocketTable::new(LoopbackNetBackend::new());

        // Validation errors.
        assert_eq!(socks.socket(99, SOCK_DGRAM, 0), Err(EAFNOSUPPORT));
        assert_eq!(socks.socket(AF_INET, SOCK_DGRAM, IPPROTO_TCP), Err(EPROTONOSUPPORT));
        assert_eq!(socks.socket(AF_INET, 99, 0), Err(EINVAL));

        let srv = socks.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP).unwrap();
        let cli = socks.socket(AF_INET, SOCK_DGRAM, 0).unwrap();
        let srv_addr = SockAddrIn::new([127, 0, 0, 1], 9000);
        socks.bind(srv, srv_addr).unwrap();
        // Duplicate bind on same port -> EADDRINUSE.
        assert_eq!(socks.bind(cli, srv_addr), Err(EADDRINUSE));

        // Empty inbox returns EAGAIN.
        let mut buf = [0u8; 64];
        assert_eq!(socks.recvfrom(srv, &mut buf), Err(EAGAIN));

        // Unconnected UDP sendto auto-binds ephemeral port; server sees peer port and replies.
        assert_eq!(socks.sendto(cli, b"ping-udp", srv_addr), Ok(8));
        let (n, peer) = socks.recvfrom(srv, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"ping-udp");
        assert_eq!(peer.ip, [127, 0, 0, 1]);
        assert!(peer.port >= 49152);

        assert_eq!(socks.sendto(srv, b"pong-udp", peer), Ok(8));
        // Connected UDP recv works on cli too.
        socks.connect(cli, srv_addr).unwrap();
        let rn = socks.recv(cli, &mut buf).unwrap();
        assert_eq!(&buf[..rn], b"pong-udp");
        assert_eq!(socks.send(cli, b"connected-dgram"), Ok(15));
        let (n2, _) = socks.recvfrom(srv, &mut buf).unwrap();
        assert_eq!(&buf[..n2], b"connected-dgram");

        socks.close(cli).unwrap();
        socks.close(srv).unwrap();
        assert_eq!(socks.close(cli), Err(EBADF));
    }

    #[test]
    fn posix_socket_table_tcp_loopback() {
        let mut socks = SocketTable::new(LoopbackNetBackend::new());
        socks.backend_mut().listen_tcp(8080, false);
        socks.backend_mut().listen_tcp(7000, true);

        // Refused connection on non-listening port.
        let s_refused = socks.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP).unwrap();
        assert_eq!(
            socks.connect(s_refused, SockAddrIn::new([127, 0, 0, 1], 9999)),
            Err(ECONNREFUSED)
        );
        // Unconnected send/recv returns ENOTCONN.
        let mut buf = [0u8; 64];
        assert_eq!(socks.send(s_refused, b"x"), Err(ENOTCONN));
        assert_eq!(socks.recv(s_refused, &mut buf), Err(ENOTCONN));
        socks.close(s_refused).unwrap();

        // Echo TCP connection.
        let s_echo = socks.socket(AF_INET, SOCK_STREAM, 0).unwrap();
        let echo_addr = SockAddrIn::new([127, 0, 0, 1], 7000);
        socks.connect(s_echo, echo_addr).unwrap();
        assert_eq!(socks.connect(s_echo, echo_addr), Err(EISCONN));
        assert_eq!(socks.send(s_echo, b"hello tcp"), Ok(9));
        let (n, peer) = socks.recvfrom(s_echo, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"hello tcp");
        assert_eq!(peer, echo_addr);
        socks.close(s_echo).unwrap();

        // Full bidirectional TCP connection with clean server EOF.
        let s_bi = socks.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP).unwrap();
        socks
            .connect(s_bi, SockAddrIn::new([127, 0, 0, 1], 8080))
            .unwrap();
        let handle = socks.backend().last_tcp_handle(8080).unwrap();
        assert_eq!(socks.send(s_bi, b"GET / HTTP/1.0\r\n\r\n"), Ok(18));

        let mut sbuf = [0u8; 32];
        let sn = socks.backend_mut().server_recv(handle, &mut sbuf).unwrap();
        assert_eq!(&sbuf[..sn], b"GET / HTTP/1.0\r\n\r\n");

        socks.backend_mut().server_send(handle, b"200 OK").unwrap();
        socks.backend_mut().server_close(handle).unwrap();

        let cn = socks.recv(s_bi, &mut buf).unwrap();
        assert_eq!(&buf[..cn], b"200 OK");
        assert_eq!(socks.recv(s_bi, &mut buf), Ok(0)); // Clean EOF.
        socks.close(s_bi).unwrap();
    }
}
