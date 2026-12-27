#![no_std]
#![no_main]

//! Cairn OS netcat networking swiss-army knife (`nc.elf`).
//!
//! Supports outbound TCP/UDP connections with interactive stdin/stdout relay,
//! single-connection listen mode (`-l`), zero-I/O port scanning (`-z`), and
//! configurable timeouts (`-w <secs>`), across both IPv4 and IPv6 endpoints.

use cairn::abi::errno;
use cairn::prelude::*;
use cairn::std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use cairn::std::{env, io, net, random, time};
use cairn_net::{Ipv6Addr, format_ipv6};

const RESET: &str = "\x1b[0m";
const BOLD_CYAN: &str = "\x1b[1;36m";
const BOLD_WHITE: &str = "\x1b[1;37m";
const BOLD_GREEN: &str = "\x1b[1;32m";
const BOLD_RED: &str = "\x1b[1;31m";
const DIM_GRAY: &str = "\x1b[90m";

fn print_help() {
    println!("{BOLD_CYAN}nc{RESET} — Cairn OS netcat TCP/UDP relay & port probe");
    println!();
    println!("{BOLD_WHITE}USAGE:{RESET}");
    println!("  nc [OPTIONS] <host> <port>     Connect to remote host and relay stdin/stdout");
    println!("  nc -l [OPTIONS] <port>         Listen on local port and relay one connection");
    println!("  nc -z [OPTIONS] <host> <port>  Zero-I/O port probe (exit 0 open, 1 closed)");
    println!();
    println!("{BOLD_WHITE}OPTIONS:{RESET}");
    println!("  -l                       Listen mode (accept single connection)");
    println!("  -u                       Use UDP datagrams instead of TCP");
    println!("  -z                       Zero-I/O scan mode (test reachability only)");
    println!("  -w <SECS>                Connect / idle timeout in seconds");
    println!("  -p <PORT>                Specify local port (convenience for -l -p <port>)");
    println!("  -v                       Verbose connection status messages");
    println!("  -h, --help               Show this help message");
}

#[derive(Clone, Copy, Debug)]
enum EndpointAddr {
    V4(Ipv4Addr),
    V6(Ipv6Addr),
}

impl EndpointAddr {
    fn display_string(self) -> String {
        match self {
            Self::V4(ip) => format!("{ip}"),
            Self::V6(ip) => format!("[{}]", format_ipv6(ip)),
        }
    }
}

fn resolve_endpoint(host: &str) -> Result<EndpointAddr> {
    let trimmed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Some(v6) = Ipv6Addr::parse(trimmed) {
        return Ok(EndpointAddr::V6(v6));
    }
    if let Some(v4) = Ipv4Addr::parse(trimmed) {
        return Ok(EndpointAddr::V4(v4));
    }
    if let Ok(v4) = net::resolve(trimmed) {
        return Ok(EndpointAddr::V4(v4));
    }
    if let Some(Ok(raw_v6)) =
        cairn::__rt::with_net_direct(|net, sys| net.dns_resolve_aaaa(sys, trimmed, None))
    {
        return Ok(EndpointAddr::V6(Ipv6Addr(raw_v6)));
    }
    Err(Error::exit_with(
        1,
        format!("{BOLD_RED}nc:{RESET} cannot resolve host '{host}'"),
    ))
}

struct V6TcpStream {
    conn_id: u32,
    closed: bool,
}

impl V6TcpStream {
    fn connect(addr: Ipv6Addr, port: u16, max_polls: u32) -> Result<Self> {
        let conn_id = cairn::__rt::with_net_direct(|net, sys| {
            net.tcp_connect_v6(sys, addr.0, port, max_polls)
        })
        .ok_or(Error::NotAvailable("direct net-svc channel"))??;
        Ok(Self {
            conn_id,
            closed: false,
        })
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        if self.closed {
            return Ok(0);
        }
        let res =
            cairn::__rt::with_net_direct(|net, sys| net.tcp_recv(sys, self.conn_id, 0, buf))
                .ok_or(Error::NotAvailable("direct net-svc channel"))?;
        match res {
            Err(errno::ERR_TIMEOUT) => Err(Error::Errno(errno::ERR_AGAIN)),
            other => Ok(other?),
        }
    }

    fn write_all(&mut self, mut buf: &[u8]) -> Result<()> {
        while !buf.is_empty() {
            let n = cairn::__rt::with_net_direct(|net, sys| net.tcp_send(sys, self.conn_id, buf))
                .ok_or(Error::NotAvailable("direct net-svc channel"))??;
            if n == 0 {
                return Err(Error::Errno(errno::ERR_AGAIN));
            }
            buf = &buf[n..];
        }
        Ok(())
    }

    fn close_inner(&mut self) {
        if !self.closed {
            self.closed = true;
            let _ =
                cairn::__rt::with_net_direct(|net, sys| net.tcp_close(sys, self.conn_id));
        }
    }
}

impl Drop for V6TcpStream {
    fn drop(&mut self) {
        self.close_inner();
    }
}

enum DualTcpStream {
    V4(TcpStream),
    V6(V6TcpStream),
}

impl DualTcpStream {
    fn connect(addr: EndpointAddr, port: u16, timeout_secs: Option<u64>) -> Result<Self> {
        let polls = timeout_secs
            .map(|s| s.saturating_mul(25_000).clamp(5_000, 400_000) as u32)
            .unwrap_or(200_000);
        match addr {
            EndpointAddr::V4(ip) => {
                if let Some(res) =
                    cairn::__rt::with_net_direct(|net, sys| net.tcp_connect(sys, ip.0, port, polls))
                {
                    let conn_id = res?;
                    return Ok(Self::V6(V6TcpStream {
                        conn_id,
                        closed: false,
                    }));
                }
                Ok(Self::V4(TcpStream::connect(ip, port)?))
            }
            EndpointAddr::V6(ip6) => Ok(Self::V6(V6TcpStream::connect(ip6, port, polls)?)),
        }
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        match self {
            Self::V4(s) => s.read(buf),
            Self::V6(s) => s.read(buf),
        }
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<()> {
        match self {
            Self::V4(s) => s.write_all(buf),
            Self::V6(s) => s.write_all(buf),
        }
    }

    fn close(self) {
        match self {
            Self::V4(s) => {
                let _ = s.close();
            }
            Self::V6(mut s) => s.close_inner(),
        }
    }
}

fn process_stdin_chunk(raw: &[u8], interactive: bool, out: &mut Vec<u8>) -> bool {
    out.clear();
    for &b in raw {
        if interactive && (b == 0x03 || b == 0x04) {
            return true;
        }
        if interactive && b == b'\r' {
            out.push(b'\n');
            io::write_str("\r\n");
        } else {
            out.push(b);
            if interactive {
                io::write_bytes(&[b]);
            }
        }
    }
    if interactive && !raw.is_empty() {
        io::flush();
    }
    false
}

fn relay_tcp(mut stream: DualTcpStream, timeout_secs: Option<u64>) -> Result<()> {
    let interactive = env::is_interactive();
    let timeout_ns = timeout_secs.map(|s| s.saturating_mul(1_000_000_000));
    let mut last_activity = time::now_ns();
    let mut net_buf = [0u8; 2048];
    let mut stdin_buf = [0u8; 512];
    let mut tx_buf = Vec::with_capacity(512);

    loop {
        let mut active = false;

        match stream.read(&mut net_buf) {
            Ok(0) => break,
            Ok(n) => {
                active = true;
                io::write_bytes(&net_buf[..n]);
                io::flush();
            }
            Err(Error::Errno(errno::ERR_AGAIN)) | Err(Error::Errno(errno::ERR_TIMEOUT)) => {}
            Err(e) => return Err(e),
        }

        if let Ok(n) = io::read_stdin(&mut stdin_buf)
            && n > 0
        {
            active = true;
            let quit = process_stdin_chunk(&stdin_buf[..n], interactive, &mut tx_buf);
            if !tx_buf.is_empty() {
                stream.write_all(&tx_buf)?;
            }
            if quit {
                break;
            }
        }

        if active {
            last_activity = time::now_ns();
        } else {
            if let Some(limit) = timeout_ns
                && time::now_ns().saturating_sub(last_activity) >= limit
            {
                break;
            }
            time::sleep_ms(5);
        }
    }

    stream.close();
    io::flush();
    Ok(())
}

fn ephemeral_udp_port() -> u16 {
    49152u16 + ((random::next_u64() as u16) % 16000)
}

fn udp_send_endpoint(local_port: u16, addr: EndpointAddr, port: u16, data: &[u8]) -> Result<usize> {
    match addr {
        EndpointAddr::V4(ip) => UdpSocket::bind(local_port).send_to(data, ip, port),
        EndpointAddr::V6(ip6) => cairn::__rt::with_net_direct(|net, sys| {
            net.udp_send_v6(sys, ip6.0, port, local_port, data)
        })
        .ok_or(Error::NotAvailable("direct net-svc channel"))?
        .map_err(Error::Errno),
    }
}

fn udp_try_recv_any(
    local_port: u16,
    v6_mode: bool,
    buf: &mut [u8],
) -> Result<Option<(usize, EndpointAddr, u16)>> {
    if v6_mode {
        let res = cairn::__rt::with_net_direct(|net, sys| {
            net.udp_recv_v6(sys, local_port, 20, buf)
        })
        .ok_or(Error::NotAvailable("direct net-svc channel"))??;
        Ok(res.map(|(ip, port, n)| (n, EndpointAddr::V6(Ipv6Addr(ip)), port)))
    } else if let Some(res) =
        cairn::__rt::with_net_direct(|net, sys| net.udp_recv(sys, local_port, 20, buf))
    {
        Ok(res?.map(|(ip, port, n)| (n, EndpointAddr::V4(Ipv4Addr(ip)), port)))
    } else {
        match UdpSocket::bind(local_port).recv_from(buf) {
            Ok((n, ip, port)) => Ok(Some((n, EndpointAddr::V4(ip), port))),
            Err(Error::Errno(errno::ERR_AGAIN)) | Err(Error::Errno(errno::ERR_TIMEOUT)) => {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }
}

fn relay_udp(
    local_port: u16,
    mut peer: Option<(EndpointAddr, u16)>,
    timeout_secs: Option<u64>,
    verbose: bool,
) -> Result<()> {
    let interactive = env::is_interactive();
    let v6_mode = matches!(peer, Some((EndpointAddr::V6(_), _)));
    let timeout_ns = timeout_secs.map(|s| s.saturating_mul(1_000_000_000));
    let mut last_activity = time::now_ns();
    let mut net_buf = [0u8; 2048];
    let mut stdin_buf = [0u8; 512];
    let mut tx_buf = Vec::with_capacity(512);

    loop {
        let mut active = false;

        if let Some((n, src_addr, src_port)) = udp_try_recv_any(local_port, v6_mode, &mut net_buf)?
        {
            active = true;
            if peer.is_none() {
                peer = Some((src_addr, src_port));
                if verbose {
                    eprintln!(
                        "{DIM_GRAY}nc: UDP peer {}:{src_port}{RESET}",
                        src_addr.display_string()
                    );
                }
            }
            io::write_bytes(&net_buf[..n]);
            io::flush();
        }

        if let Ok(n) = io::read_stdin(&mut stdin_buf)
            && n > 0
        {
            active = true;
            let quit = process_stdin_chunk(&stdin_buf[..n], interactive, &mut tx_buf);
            if !tx_buf.is_empty()
                && let Some((dst_addr, dst_port)) = peer
            {
                let _ = udp_send_endpoint(local_port, dst_addr, dst_port, &tx_buf)?;
            }
            if quit {
                break;
            }
        }

        if active {
            last_activity = time::now_ns();
        } else {
            if let Some(limit) = timeout_ns
                && time::now_ns().saturating_sub(last_activity) >= limit
            {
                break;
            }
            time::sleep_ms(5);
        }
    }

    io::flush();
    Ok(())
}

fn listen_tcp(port: u16, timeout_secs: Option<u64>, verbose: bool) -> Result<()> {
    let listener = TcpListener::bind(port).map_err(|e| {
        Error::exit_with(
            1,
            format!("{BOLD_RED}nc:{RESET} failed to listen on port {port}: {e}"),
        )
    })?;
    if verbose {
        eprintln!("{DIM_GRAY}nc: listening on 0.0.0.0:{port} ...{RESET}");
        io::flush();
    }

    let start_ns = time::now_ns();
    let timeout_ns = timeout_secs.map(|s| s.saturating_mul(1_000_000_000));
    let mut stdin_buf = [0u8; 16];

    loop {
        if let Ok(n) = io::read_stdin(&mut stdin_buf)
            && stdin_buf[..n].iter().any(|&b| b == 0x03 || b == 0x04)
        {
            return Ok(());
        }
        match listener.accept_timeout(50) {
            Ok((stream, peer_ip, peer_port)) => {
                if verbose {
                    eprintln!(
                        "{BOLD_GREEN}nc:{RESET} connection from {peer_ip}:{peer_port}"
                    );
                    io::flush();
                }
                return relay_tcp(DualTcpStream::V4(stream), timeout_secs);
            }
            Err(Error::Errno(errno::ERR_AGAIN)) | Err(Error::Errno(errno::ERR_TIMEOUT)) => {
                if let Some(limit) = timeout_ns
                    && time::now_ns().saturating_sub(start_ns) >= limit
                {
                    return Err(Error::exit_with(
                        1,
                        format!("{BOLD_RED}nc:{RESET} listen timed out after {}s", timeout_secs.unwrap_or(0)),
                    ));
                }
                time::sleep_ms(10);
            }
            Err(e) => {
                return Err(Error::exit_with(
                    1,
                    format!("{BOLD_RED}nc:{RESET} accept failed: {e}"),
                ));
            }
        }
    }
}

fn parse_port(raw: &str) -> Result<u16> {
    let p = raw.parse::<u16>().map_err(|_| {
        Error::exit_with(1, format!("{BOLD_RED}nc:{RESET} invalid port '{raw}'"))
    })?;
    if p == 0 {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}nc:{RESET} port must be in 1..=65535"),
        ));
    }
    Ok(p)
}

#[cairn::main]
fn main() -> Result<()> {
    let args = env::args();
    if args.is_empty() {
        print_help();
        return Ok(());
    }

    let mut listen = false;
    let mut udp = false;
    let mut zero_io = false;
    let mut verbose = false;
    let mut timeout_secs: Option<u64> = None;
    let mut local_port_opt: Option<u16> = None;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-h" || arg == "--help" {
            print_help();
            return Ok(());
        } else if arg == "-w" {
            i += 1;
            let val = args.get(i).ok_or_else(|| {
                Error::exit_with(1, format!("{BOLD_RED}nc:{RESET} -w requires timeout seconds"))
            })?;
            timeout_secs = Some(val.parse::<u64>().map_err(|_| {
                Error::exit_with(1, format!("{BOLD_RED}nc:{RESET} invalid timeout '{val}'"))
            })?);
        } else if let Some(val) = arg.strip_prefix("-w")
            && !val.is_empty()
        {
            timeout_secs = Some(val.parse::<u64>().map_err(|_| {
                Error::exit_with(1, format!("{BOLD_RED}nc:{RESET} invalid timeout '{val}'"))
            })?);
        } else if arg == "-p" {
            i += 1;
            let val = args.get(i).ok_or_else(|| {
                Error::exit_with(1, format!("{BOLD_RED}nc:{RESET} -p requires a port"))
            })?;
            local_port_opt = Some(parse_port(val)?);
        } else if arg.starts_with('-') && arg.len() > 1 && !arg.starts_with("--") {
            for ch in arg[1..].chars() {
                match ch {
                    'l' => listen = true,
                    'u' => udp = true,
                    'z' => zero_io = true,
                    'v' => verbose = true,
                    other => {
                        return Err(Error::exit_with(
                            1,
                            format!("{BOLD_RED}nc:{RESET} unknown flag '-{other}' (run 'nc --help')"),
                        ));
                    }
                }
            }
        } else if arg.starts_with("--") {
            return Err(Error::exit_with(
                1,
                format!("{BOLD_RED}nc:{RESET} unknown option '{arg}' (run 'nc --help')"),
            ));
        } else {
            positional.push(String::from(arg));
        }
        i += 1;
    }

    if listen {
        let port = if let Some(p) = local_port_opt {
            p
        } else if positional.len() == 1 {
            parse_port(&positional[0])?
        } else if positional.len() == 2 {
            parse_port(&positional[1])?
        } else {
            return Err(Error::exit_with(
                1,
                format!("{BOLD_RED}nc:{RESET} listen mode usage: nc -l [-u] <port>"),
            ));
        };

        if udp {
            if verbose {
                eprintln!("{DIM_GRAY}nc: listening for UDP datagrams on port {port} ...{RESET}");
                io::flush();
            }
            return relay_udp(port, None, timeout_secs, verbose);
        }
        return listen_tcp(port, timeout_secs, verbose);
    }

    if positional.len() != 2 {
        return Err(Error::exit_with(
            1,
            format!("{BOLD_RED}nc:{RESET} expected <host> <port> (run 'nc --help')"),
        ));
    }

    let host = &positional[0];
    let port = parse_port(&positional[1])?;
    let addr = resolve_endpoint(host)?;

    if zero_io {
        if udp {
            let lport = local_port_opt.unwrap_or_else(ephemeral_udp_port);
            match udp_send_endpoint(lport, addr, port, &[]) {
                Ok(_) => {
                    if verbose {
                        println!(
                            "{BOLD_GREEN}Connection to {} {port} port [udp] succeeded!{RESET}",
                            addr.display_string()
                        );
                    }
                    return Ok(());
                }
                Err(e) => {
                    if verbose {
                        eprintln!(
                            "{BOLD_RED}nc:{RESET} UDP probe to {}:{port} failed: {e}",
                            addr.display_string()
                        );
                    }
                    return Err(Error::exit_code(1));
                }
            }
        } else {
            match DualTcpStream::connect(addr, port, timeout_secs.or(Some(5))) {
                Ok(stream) => {
                    stream.close();
                    if verbose {
                        println!(
                            "{BOLD_GREEN}Connection to {} {port} port [tcp] succeeded!{RESET}",
                            addr.display_string()
                        );
                    }
                    return Ok(());
                }
                Err(e) => {
                    if verbose {
                        eprintln!(
                            "{BOLD_RED}nc:{RESET} connect to {}:{port} failed: {e}",
                            addr.display_string()
                        );
                    }
                    return Err(Error::exit_code(1));
                }
            }
        }
    }

    if udp {
        let lport = local_port_opt.unwrap_or_else(ephemeral_udp_port);
        if verbose {
            eprintln!(
                "{DIM_GRAY}nc: UDP target {}:{port} (local port {lport}){RESET}",
                addr.display_string()
            );
            io::flush();
        }
        return relay_udp(lport, Some((addr, port)), timeout_secs, verbose);
    }

    let stream = DualTcpStream::connect(addr, port, timeout_secs).map_err(|e| {
        Error::exit_with(
            1,
            format!(
                "{BOLD_RED}nc:{RESET} failed to connect to {}:{port}: {e}",
                addr.display_string()
            ),
        )
    })?;
    if verbose {
        eprintln!(
            "{BOLD_GREEN}nc:{RESET} connected to {}:{port}",
            addr.display_string()
        );
        io::flush();
    }
    relay_tcp(stream, timeout_secs)
}
