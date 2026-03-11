//! High-level resolver operations

use std::cell::Cell;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::time::{Duration, Instant};
use std::vec::IntoIter;

use log::info;

use crate::address::address_name;
use crate::config::DnsConfig;
use crate::message::{Message, Qr, Question, MESSAGE_LIMIT};
use crate::record::{Class, Ptr, Record, RecordType, A, AAAA};
use crate::socket::{DnsSocket, Error};

/// Performs resolution operations
pub struct DnsResolver {
    sock: DnsSocket,
    config: DnsConfig,
    /// Index of `config.name_servers` to use in next DNS request;
    /// ignored if `config.rotate` is `false`.
    next_ns: Cell<usize>,
}

impl DnsResolver {
    /// Constructs a `DnsResolver` using the given configuration.
    pub fn new(config: DnsConfig) -> io::Result<DnsResolver> {
        let bind = bind_addr(&config.name_servers);
        let sock = DnsSocket::bind((bind, 0))?;
        DnsResolver::with_sock(sock, config)
    }

    /// Constructs a `DnsResolver` using the given configuration and bound
    /// to the given address.
    pub fn bind<A: ToSocketAddrs>(addr: A, config: DnsConfig) -> io::Result<DnsResolver> {
        let sock = DnsSocket::bind(addr)?;
        DnsResolver::with_sock(sock, config)
    }

    fn with_sock(sock: DnsSocket, config: DnsConfig) -> io::Result<DnsResolver> {
        Ok(DnsResolver {
            sock,
            config,
            next_ns: Cell::new(0),
        })
    }

    /// Resolves an IPv4 or IPv6 address to a hostname.
    pub fn resolve_addr(&self, addr: &IpAddr) -> io::Result<String> {
        convert_error("failed to resolve address", || {
            let mut out_msg = self.basic_message();

            out_msg.question.push(Question::new(
                address_name(addr),
                RecordType::Ptr,
                Class::Internet,
            ));

            let mut buf = [0; MESSAGE_LIMIT];
            let msg = self.send_message(&out_msg, &mut buf)?;

            for rr in msg.answer.into_iter() {
                if rr.r_type == RecordType::Ptr {
                    let ptr = rr.read_rdata::<Ptr>()?;
                    let mut name = ptr.name;
                    if name.ends_with('.') {
                        name.pop();
                    }
                    return Ok(name);
                }
            }

            Err(Error::IoError(io::Error::new(
                io::ErrorKind::Other,
                "failed to resolve address: name not found",
            )))
        })
    }

    /// Resolves a hostname to a series of IPv4 or IPv6 addresses.
    pub fn resolve_host(&self, host: &str) -> io::Result<ResolveHost> {
        convert_error("failed to resolve host", || {
            query_names(host, &self.config, |name| {
                let mut err;
                let mut res = Vec::new();

                info!("attempting lookup of name \"{}\"", name);

                if self.config.use_inet6 {
                    err = self
                        .resolve_host_v6(&name, |ip| res.push(IpAddr::V6(ip)))
                        .err();

                    if res.is_empty() {
                        err = err.or_else(|| {
                            self.resolve_host_v4(&name, |ip| {
                                res.push(IpAddr::V6(ip.to_ipv6_mapped()))
                            })
                            .err()
                        });
                    }
                } else {
                    err = self
                        .resolve_host_v4(&name, |ip| res.push(IpAddr::V4(ip)))
                        .err();
                    err = err.or_else(|| {
                        self.resolve_host_v6(&name, |ip| res.push(IpAddr::V6(ip)))
                            .err()
                    });
                }

                if !res.is_empty() {
                    return Ok(ResolveHost(res.into_iter()));
                }

                if let Some(e) = err {
                    Err(e)
                } else {
                    Err(Error::IoError(io::Error::new(
                        io::ErrorKind::Other,
                        "failed to resolve host: name not found",
                    )))
                }
            })
        })
    }

    /// Requests a type of record from the DNS server and returns the results.
    pub fn resolve_record<Rec: Record>(&self, name: &str) -> io::Result<Vec<Rec>> {
        convert_error("failed to resolve record", || {
            let r_ty = Rec::record_type();
            let mut msg = self.basic_message();

            msg.question
                .push(Question::new(name.to_owned(), r_ty, Class::Internet));

            let mut buf = [0; MESSAGE_LIMIT];
            let reply = self.send_message(&msg, &mut buf)?;

            let mut rec = Vec::new();

            for rr in reply.answer.into_iter() {
                if rr.r_type == r_ty {
                    rec.push(rr.read_rdata::<Rec>()?);
                }
            }

            Ok(rec)
        })
    }

    fn resolve_host_v4<F>(&self, host: &str, mut f: F) -> Result<(), Error>
    where
        F: FnMut(Ipv4Addr),
    {
        let mut out_msg = self.basic_message();

        out_msg.question.push(Question::new(
            host.to_owned(),
            RecordType::A,
            Class::Internet,
        ));

        let mut buf = [0; MESSAGE_LIMIT];
        let msg = self.send_message(&out_msg, &mut buf)?;

        for rr in msg.answer.into_iter() {
            if rr.r_type == RecordType::A {
                let a = rr.read_rdata::<A>()?;
                f(a.address);
            }
        }

        Ok(())
    }

    fn resolve_host_v6<F>(&self, host: &str, mut f: F) -> Result<(), Error>
    where
        F: FnMut(Ipv6Addr),
    {
        let mut out_msg = self.basic_message();

        out_msg.question.push(Question::new(
            host.to_owned(),
            RecordType::AAAA,
            Class::Internet,
        ));

        let mut buf = [0; MESSAGE_LIMIT];
        let msg = self.send_message(&out_msg, &mut buf)?;

        for rr in msg.answer.into_iter() {
            if rr.r_type == RecordType::AAAA {
                let aaaa = rr.read_rdata::<AAAA>()?;
                f(aaaa.address);
            }
        }

        Ok(())
    }

    fn basic_message(&self) -> Message {
        let mut msg = Message::new();

        msg.header.recursion_desired = true;
        msg
    }

    /// Sends a message to the DNS server and attempts to read a response.
    #[allow(dropping_references)] // for the workaround below
    pub fn send_message<'buf>(
        &self,
        out_msg: &Message,
        buf: &'buf mut [u8],
    ) -> Result<Message<'buf>, Error> {
        let mut last_err = None;

        // FIXME(rust-lang/rust#21906):
        // Workaround for mutable borrow interfering with itself.
        // The drop probably isn't necessary, but it makes me feel better.
        let buf_ptr = buf as *mut _;
        drop(buf);

        'retry: for retries in 0..self.config.attempts {
            let ns_addr = if self.config.rotate {
                self.next_nameserver()
            } else {
                let n = self.config.name_servers.len();
                self.config.name_servers[retries as usize % n]
            };

            let mut timeout = self.config.timeout;

            info!("resolver sending message to {}", ns_addr);

            self.sock.send_message(out_msg, ns_addr)?;

            loop {
                self.sock.get().set_read_timeout(Some(timeout))?;

                // The other part of the aforementioned workaround.
                let buf = unsafe { &mut *buf_ptr };

                let start = Instant::now();

                match self.sock.recv_message(&ns_addr, buf) {
                    Ok(None) => {
                        let passed = start.elapsed();

                        // Maintain the right total timeout if we're interrupted
                        // by irrelevant messages.
                        if timeout < passed {
                            timeout = Duration::from_secs(0);
                        } else {
                            timeout -= passed;
                        }
                    }
                    Ok(Some(msg)) => {
                        // Ignore irrelevant messages
                        if msg.header.id == out_msg.header.id && msg.header.qr == Qr::Response {
                            msg.get_error()?;
                            return Ok(msg);
                        }
                    }
                    Err(e) => {
                        // Retry on timeout
                        if e.is_timeout() {
                            last_err = Some(e);
                            continue 'retry;
                        }
                        // Immediately bail for other errors
                        return Err(e);
                    }
                }
            }
        }

        Err(last_err.unwrap())
    }

    fn next_nameserver(&self) -> SocketAddr {
        let n = self.next_ns.get();
        self.next_ns.set((n + 1) % self.config.name_servers.len());
        self.config.name_servers[n]
    }
}

fn bind_addr(name_servers: &[SocketAddr]) -> IpAddr {
    match name_servers.first() {
        Some(&SocketAddr::V6(_)) => IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0)),
        _ => IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
    }
}

fn convert_error<T, F>(desc: &str, f: F) -> io::Result<T>
where
    F: FnOnce() -> Result<T, Error>,
{
    match f() {
        Ok(t) => Ok(t),
        Err(Error::IoError(e)) => Err(e),
        Err(e) => Err(io::Error::new(
            io::ErrorKind::Other,
            format!("{}: {}", desc, e),
        )),
    }
}

fn query_names<F, T>(name: &str, config: &DnsConfig, mut f: F) -> Result<T, Error>
where
    F: FnMut(String) -> Result<T, Error>,
{
    // A trailing dot means the name is fully qualified; use it as-is.
    if name.ends_with('.') {
        return f(name.to_owned());
    }

    let dot_count = name.chars().filter(|&c| c == '.').count() as u32;

    // Per resolv.conf(5):
    // - dots < ndots: try search domains first, then the absolute name
    // - dots >= ndots: try the absolute name first, then search domains as fallback
    let names: Vec<String> = if dot_count < config.n_dots {
        // Search-first: suffixed names, then bare name
        with_suffixes(name, &config.search)
    } else {
        // Absolute-first: bare name, then suffixed names
        let mut v = vec![name.to_owned()];
        for s in &config.search {
            v.push(format!("{}.{}", name, s));
        }
        v
    };

    let mut last_err = None;

    for candidate in names {
        match f(candidate) {
            Ok(t) => return Ok(t),
            Err(e) => last_err = Some(e),
        }
    }

    Err(last_err.unwrap_or_else(|| {
        Error::IoError(io::Error::new(
            io::ErrorKind::Other,
            "failed to resolve host: name not found",
        ))
    }))
}

fn with_suffixes(host: &str, suffixes: &[String]) -> Vec<String> {
    let mut v = suffixes
        .iter()
        .map(|s| format!("{}.{}", host, s))
        .collect::<Vec<_>>();
    v.push(host.to_owned());
    v
}

/// Resolves an IPv4 or IPv6 address to a hostname.
pub fn resolve_addr(addr: &IpAddr) -> io::Result<String> {
    let r = DnsResolver::new(DnsConfig::load_default()?)?;
    r.resolve_addr(addr)
}

/// Resolves a hostname to one or more IPv4 or IPv6 addresses.
///
/// # Example
///
/// ```no_run
/// use sync_resolve::resolve_host;
/// # use std::io;
///
/// # fn _foo() -> io::Result<()> {
/// for addr in resolve_host("rust-lang.org")? {
///     println!("found address: {}", addr);
/// }
/// # Ok(())
/// # }
/// ```
pub fn resolve_host(host: &str) -> io::Result<ResolveHost> {
    let r = DnsResolver::new(DnsConfig::load_default()?)?;
    r.resolve_host(host)
}

/// Yields a series of `IpAddr` values from `resolve_host`.
pub struct ResolveHost(IntoIter<IpAddr>);

impl Iterator for ResolveHost {
    type Item = IpAddr;

    fn next(&mut self) -> Option<IpAddr> {
        self.0.next()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DnsConfig;
    use crate::socket::Error;
    use std::net::SocketAddr;
    use std::time::Duration;

    fn test_config(n_dots: u32, search: Vec<&str>) -> DnsConfig {
        DnsConfig {
            name_servers: vec!["127.0.0.1:53".parse::<SocketAddr>().unwrap()],
            search: search.into_iter().map(String::from).collect(),
            n_dots,
            timeout: Duration::from_secs(5),
            attempts: 1,
            rotate: false,
            use_inet6: false,
        }
    }

    /// Collect all candidate names that query_names would try,
    /// by having the callback always fail.
    fn collect_attempted_names(name: &str, config: &DnsConfig) -> Vec<String> {
        let attempted = std::cell::RefCell::new(Vec::new());
        let _: Result<(), _> = query_names(name, config, |candidate| {
            attempted.borrow_mut().push(candidate);
            Err(Error::IoError(io::Error::new(
                io::ErrorKind::Other,
                "test",
            )))
        });
        attempted.into_inner()
    }

    #[test]
    fn trailing_dot_uses_absolute_only() {
        let config = test_config(1, vec!["example.com"]);
        let names = collect_attempted_names("host.example.com.", &config);
        assert_eq!(names, vec!["host.example.com."]);
    }

    #[test]
    fn bare_hostname_tries_search_first_then_absolute() {
        // "webproxy" has 0 dots, ndots=1, so 0 < 1: search first
        let config = test_config(1, vec!["corp.example.com", "example.com"]);
        let names = collect_attempted_names("webproxy", &config);
        assert_eq!(
            names,
            vec![
                "webproxy.corp.example.com",
                "webproxy.example.com",
                "webproxy",
            ]
        );
    }

    #[test]
    fn dotted_name_at_ndots_tries_absolute_first_then_search() {
        // "some.host" has 1 dot, ndots=1, so 1 >= 1: absolute first
        let config = test_config(1, vec!["corp.example.com", "example.com"]);
        let names = collect_attempted_names("some.host", &config);
        assert_eq!(
            names,
            vec![
                "some.host",
                "some.host.corp.example.com",
                "some.host.example.com",
            ]
        );
    }

    #[test]
    fn dotted_name_above_ndots_tries_absolute_first() {
        // "a.b.c" has 2 dots, ndots=1, so 2 >= 1: absolute first
        let config = test_config(1, vec!["example.com"]);
        let names = collect_attempted_names("a.b.c", &config);
        assert_eq!(names, vec!["a.b.c", "a.b.c.example.com"]);
    }

    #[test]
    fn ndots_zero_always_tries_absolute_first() {
        let config = test_config(0, vec!["example.com"]);
        let names = collect_attempted_names("webproxy", &config);
        assert_eq!(names, vec!["webproxy", "webproxy.example.com"]);
    }

    #[test]
    fn ndots_two_single_dot_tries_search_first() {
        // "some.host" has 1 dot, ndots=2, so 1 < 2: search first
        let config = test_config(2, vec!["example.com"]);
        let names = collect_attempted_names("some.host", &config);
        assert_eq!(
            names,
            vec!["some.host.example.com", "some.host"]
        );
    }

    #[test]
    fn empty_search_list_tries_absolute_only() {
        let config = test_config(1, vec![]);
        let names = collect_attempted_names("webproxy", &config);
        assert_eq!(names, vec!["webproxy"]);
    }

    #[test]
    fn returns_first_success() {
        let config = test_config(1, vec!["example.com"]);
        let result = query_names("webproxy", &config, |candidate| {
            if candidate == "webproxy.example.com" {
                Ok(candidate)
            } else {
                Err(Error::IoError(io::Error::new(
                    io::ErrorKind::Other,
                    "not found",
                )))
            }
        });
        assert_eq!(result.unwrap(), "webproxy.example.com");
    }
}
