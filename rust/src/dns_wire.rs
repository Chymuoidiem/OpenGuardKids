//! Pure-Rust RFC 1035 / EDNS0 DNS wire parser, serializer, LRU TTL cache,
//! upstream UDP/TCP forwarder, SafeSearch CNAME rewriter, and native UDP/TCP listeners.
//!
//! Runs completely outside the Python GIL (`py.detach`) with zero `dnspython` or
//! `socketserver` overhead on the hot path.

use pyo3::prelude::*;
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

// DNS header flag bits
pub const FLAG_QR: u16 = 0x8000;
pub const FLAG_OPCODE_MASK: u16 = 0x7800;
pub const FLAG_AA: u16 = 0x0400;
pub const FLAG_TC: u16 = 0x0200;
pub const FLAG_RD: u16 = 0x0100;
pub const FLAG_RA: u16 = 0x0080;
pub const FLAG_CD: u16 = 0x0010;
pub const FLAG_RCODE_MASK: u16 = 0x000F;

// DNS RCODEs
pub const RCODE_NOERROR: u16 = 0;
pub const RCODE_FORMERR: u16 = 1;
pub const RCODE_SERVFAIL: u16 = 2;
pub const RCODE_NXDOMAIN: u16 = 3;
pub const RCODE_NOTIMP: u16 = 4;
pub const RCODE_REFUSED: u16 = 5;

// Common QTYPE / RTYPEs
pub const TYPE_A: u16 = 1;
pub const TYPE_NS: u16 = 2;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_MX: u16 = 15;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_SRV: u16 = 33;
pub const TYPE_DNAME: u16 = 39;
pub const TYPE_OPT: u16 = 41;
pub const TYPE_HTTPS: u16 = 65;

pub const CLASS_IN: u16 = 1;
pub const TIMED_TTL: u32 = 30;

#[derive(Debug, Clone)]
pub struct DnsQuestion {
    /// Original case with trailing dot (e.g. "KHANACADEMY.org.")
    pub qname_orig: String,
    /// Canonical lowercase with trailing dot (e.g. "khanacademy.org.")
    pub qname_canon: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone)]
pub struct DnsRr {
    pub name: String,
    pub rtype: u16,
    pub rclass: u16,
    pub ttl: u32,
    /// Uncompressed RDATA (domain names inside CNAME/NS/PTR/DNAME/MX/SOA/SRV are expanded)
    pub rdata: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct DnsPacket {
    pub id: u16,
    pub flags: u16,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsRr>,
    pub authorities: Vec<DnsRr>,
    pub additionals: Vec<DnsRr>,
    pub edns_payload: u16,
    pub want_dnssec: bool,
}

impl DnsPacket {
    #[inline]
    pub fn rcode(&self) -> u16 {
        self.flags & FLAG_RCODE_MASK
    }

    #[inline]
    pub fn set_rcode(&mut self, rcode: u16) {
        self.flags = (self.flags & !FLAG_RCODE_MASK) | (rcode & FLAG_RCODE_MASK);
    }

    #[inline]
    pub fn opcode(&self) -> u16 {
        (self.flags & FLAG_OPCODE_MASK) >> 11
    }

    #[inline]
    pub fn is_response(&self) -> bool {
        (self.flags & FLAG_QR) != 0
    }

    pub fn clamp_ttls(&mut self, limit: u32) {
        for rr in self
            .answers
            .iter_mut()
            .chain(self.authorities.iter_mut())
            .chain(self.additionals.iter_mut())
        {
            if rr.rtype != TYPE_OPT && rr.ttl > limit {
                rr.ttl = limit;
            }
        }
    }

    pub fn subtract_ttl_age(&mut self, age: u32) {
        for rr in self
            .answers
            .iter_mut()
            .chain(self.authorities.iter_mut())
            .chain(self.additionals.iter_mut())
        {
            if rr.rtype != TYPE_OPT {
                rr.ttl = rr.ttl.saturating_sub(age);
            }
        }
    }

    pub fn min_ttl(&self) -> u32 {
        let mut m: u32 = 300;
        for rr in self
            .answers
            .iter()
            .chain(self.authorities.iter())
            .chain(self.additionals.iter())
        {
            if rr.rtype != TYPE_OPT && rr.ttl < m {
                m = rr.ttl;
            }
        }
        m
    }
}

/// Decode a compressed DNS domain name at `offset`, returning `(name_with_trailing_dot, next_offset)`.
pub fn read_name(wire: &[u8], start: usize) -> Result<(String, usize), &'static str> {
    let mut pos = start;
    let mut jumped = false;
    let mut next_pos = start;
    let mut hops = 0usize;
    let mut total_wire_len = 0usize;
    let mut labels: Vec<String> = Vec::with_capacity(6);

    loop {
        if pos >= wire.len() {
            return Err("truncated DNS name");
        }
        let len = wire[pos];
        if len == 0 {
            if !jumped {
                next_pos = pos + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= wire.len() {
                return Err("truncated DNS compression pointer");
            }
            let ptr_off = (((len & 0x3F) as usize) << 8) | (wire[pos + 1] as usize);
            if ptr_off >= wire.len() {
                return Err("DNS compression pointer out of range");
            }
            if !jumped {
                next_pos = pos + 2;
                jumped = true;
            }
            hops += 1;
            if hops > 64 {
                return Err("DNS compression pointer loop");
            }
            pos = ptr_off;
            continue;
        }
        if (len & 0xC0) != 0 {
            return Err("invalid DNS label header bits");
        }
        let llen = len as usize;
        pos += 1;
        if pos + llen > wire.len() {
            return Err("truncated DNS label");
        }
        total_wire_len += 1 + llen;
        if total_wire_len > 255 {
            return Err("DNS name exceeds 255 octets");
        }
        // Preserve ASCII / UTF-8 label bytes cleanly.
        let slice = &wire[pos..pos + llen];
        let mut s = String::with_capacity(llen);
        for &b in slice {
            if b == b'.' || b == b'\\' {
                s.push('\\');
                s.push(b as char);
            } else if b.is_ascii_graphic() {
                s.push(b as char);
            } else {
                s.push_str(&format!("\\{:03}", b));
            }
        }
        labels.push(s);
        pos += llen;
    }

    if labels.is_empty() {
        Ok((".".to_string(), next_pos))
    } else {
        let mut out = labels.join(".");
        out.push('.');
        Ok((out, next_pos))
    }
}

/// Encode an uncompressed DNS domain name (with or without trailing dot) into `out`.
pub fn write_name(name: &str, out: &mut Vec<u8>) -> Result<(), &'static str> {
    let trimmed = name.trim_end_matches('.');
    if trimmed.is_empty() {
        out.push(0);
        return Ok(());
    }
    let mut total = 1usize; // root zero byte
    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err("invalid DNS label length");
        }
        total += 1 + bytes.len();
        if total > 255 {
            return Err("DNS name too long");
        }
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0);
    Ok(())
}

/// Decompress embedded domain names in known RDATA types so RRs can be moved across packets safely.
fn parse_rdata(wire: &[u8], rtype: u16, rdata_start: usize, rdlen: usize) -> Result<Vec<u8>, &'static str> {
    let rdata_end = rdata_start + rdlen;
    if rdata_end > wire.len() {
        return Err("truncated RR rdata");
    }
    let raw = &wire[rdata_start..rdata_end];
    match rtype {
        TYPE_CNAME | TYPE_NS | TYPE_PTR | TYPE_DNAME => {
            let (nm, next) = read_name(wire, rdata_start)?;
            if next != rdata_end {
                return Err("trailing bytes in name RR");
            }
            let mut out = Vec::with_capacity(nm.len() + 2);
            write_name(&nm, &mut out)?;
            Ok(out)
        }
        TYPE_MX => {
            if rdlen < 3 {
                return Err("truncated MX rdata");
            }
            let (nm, next) = read_name(wire, rdata_start + 2)?;
            if next != rdata_end {
                return Err("trailing bytes in MX rdata");
            }
            let mut out = Vec::with_capacity(2 + nm.len() + 2);
            out.extend_from_slice(&raw[..2]);
            write_name(&nm, &mut out)?;
            Ok(out)
        }
        TYPE_SOA => {
            let (mname, p1) = read_name(wire, rdata_start)?;
            let (rname, p2) = read_name(wire, p1)?;
            if p2 + 20 != rdata_end {
                return Err("invalid SOA rdata");
            }
            let mut out = Vec::with_capacity(mname.len() + rname.len() + 24);
            write_name(&mname, &mut out)?;
            write_name(&rname, &mut out)?;
            out.extend_from_slice(&wire[p2..rdata_end]);
            Ok(out)
        }
        TYPE_SRV => {
            if rdlen < 7 {
                return Err("truncated SRV rdata");
            }
            let (target, next) = read_name(wire, rdata_start + 6)?;
            if next != rdata_end {
                return Err("trailing bytes in SRV rdata");
            }
            let mut out = Vec::with_capacity(6 + target.len() + 2);
            out.extend_from_slice(&raw[..6]);
            write_name(&target, &mut out)?;
            Ok(out)
        }
        _ => Ok(raw.to_vec()),
    }
}

fn parse_rrs(wire: &[u8], pos: &mut usize, count: usize) -> Result<Vec<DnsRr>, &'static str> {
    let mut rrs = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        let (name, after_name) = read_name(wire, *pos)?;
        if after_name + 10 > wire.len() {
            return Err("truncated RR header");
        }
        let rtype = u16::from_be_bytes([wire[after_name], wire[after_name + 1]]);
        let rclass = u16::from_be_bytes([wire[after_name + 2], wire[after_name + 3]]);
        let ttl = u32::from_be_bytes([
            wire[after_name + 4],
            wire[after_name + 5],
            wire[after_name + 6],
            wire[after_name + 7],
        ]);
        let rdlen = u16::from_be_bytes([wire[after_name + 8], wire[after_name + 9]]) as usize;
        let rdata_start = after_name + 10;
        let rdata = parse_rdata(wire, rtype, rdata_start, rdlen)?;
        *pos = rdata_start + rdlen;
        rrs.push(DnsRr {
            name,
            rtype,
            rclass,
            ttl,
            rdata,
        });
    }
    Ok(rrs)
}

pub fn parse_packet(wire: &[u8]) -> Result<DnsPacket, &'static str> {
    if wire.len() < 12 {
        return Err("DNS packet shorter than 12-byte header");
    }
    let id = u16::from_be_bytes([wire[0], wire[1]]);
    let flags = u16::from_be_bytes([wire[2], wire[3]]);
    let qdcount = u16::from_be_bytes([wire[4], wire[5]]) as usize;
    let ancount = u16::from_be_bytes([wire[6], wire[7]]) as usize;
    let nscount = u16::from_be_bytes([wire[8], wire[9]]) as usize;
    let arcount = u16::from_be_bytes([wire[10], wire[11]]) as usize;

    let mut pos = 12usize;
    let mut questions = Vec::with_capacity(qdcount.min(8));
    for _ in 0..qdcount {
        let (qname_orig, after_name) = read_name(wire, pos)?;
        if after_name + 4 > wire.len() {
            return Err("truncated DNS question");
        }
        let qtype = u16::from_be_bytes([wire[after_name], wire[after_name + 1]]);
        let qclass = u16::from_be_bytes([wire[after_name + 2], wire[after_name + 3]]);
        pos = after_name + 4;
        let qname_canon = qname_orig.to_ascii_lowercase();
        questions.push(DnsQuestion {
            qname_orig,
            qname_canon,
            qtype,
            qclass,
        });
    }

    let answers = parse_rrs(wire, &mut pos, ancount)?;
    let authorities = parse_rrs(wire, &mut pos, nscount)?;
    let raw_additionals = parse_rrs(wire, &mut pos, arcount)?;

    let mut edns_payload: u16 = 512;
    let mut want_dnssec = false;
    let mut additionals = Vec::with_capacity(raw_additionals.len());
    for rr in raw_additionals {
        if rr.rtype == TYPE_OPT {
            edns_payload = rr.rclass.max(512);
            want_dnssec = (rr.ttl & 0x8000) != 0;
        } else {
            additionals.push(rr);
        }
    }

    Ok(DnsPacket {
        id,
        flags,
        questions,
        answers,
        authorities,
        additionals,
        edns_payload,
        want_dnssec,
    })
}

fn encode_rr(rr: &DnsRr, out: &mut Vec<u8>) -> Result<(), &'static str> {
    write_name(&rr.name, out)?;
    out.extend_from_slice(&rr.rtype.to_be_bytes());
    out.extend_from_slice(&rr.rclass.to_be_bytes());
    out.extend_from_slice(&rr.ttl.to_be_bytes());
    out.extend_from_slice(&(rr.rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(&rr.rdata);
    Ok(())
}

pub fn serialize_packet(pkt: &DnsPacket, max_size: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(&pkt.id.to_be_bytes());
    out.extend_from_slice(&pkt.flags.to_be_bytes());
    out.extend_from_slice(&(pkt.questions.len() as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // ancount placeholder
    out.extend_from_slice(&0u16.to_be_bytes()); // nscount placeholder
    out.extend_from_slice(&0u16.to_be_bytes()); // arcount placeholder

    for q in &pkt.questions {
        let _ = write_name(&q.qname_orig, &mut out);
        out.extend_from_slice(&q.qtype.to_be_bytes());
        out.extend_from_slice(&q.qclass.to_be_bytes());
    }

    let mut an_written: u16 = 0;
    let mut ns_written: u16 = 0;
    let mut ar_written: u16 = 0;
    let mut truncated = false;

    for rr in &pkt.answers {
        let before = out.len();
        if encode_rr(rr, &mut out).is_err() || out.len() > max_size {
            out.truncate(before);
            truncated = true;
            break;
        }
        an_written += 1;
    }

    if !truncated {
        for rr in &pkt.authorities {
            let before = out.len();
            if encode_rr(rr, &mut out).is_err() || out.len() > max_size {
                out.truncate(before);
                truncated = true;
                break;
            }
            ns_written += 1;
        }
    }

    if !truncated {
        for rr in &pkt.additionals {
            let before = out.len();
            if encode_rr(rr, &mut out).is_err() || out.len() > max_size {
                out.truncate(before);
                truncated = true;
                break;
            }
            ar_written += 1;
        }
    }

    let final_flags = if truncated {
        pkt.flags | FLAG_TC
    } else {
        pkt.flags
    };
    out[2..4].copy_from_slice(&final_flags.to_be_bytes());
    out[6..8].copy_from_slice(&an_written.to_be_bytes());
    out[8..10].copy_from_slice(&ns_written.to_be_bytes());
    out[10..12].copy_from_slice(&ar_written.to_be_bytes());
    out
}

pub fn make_response_base(req: &DnsPacket, rcode: u16) -> DnsPacket {
    let mut flags = FLAG_QR | FLAG_RA | (req.flags & (FLAG_RD | FLAG_CD));
    flags = (flags & !FLAG_RCODE_MASK) | (rcode & FLAG_RCODE_MASK);
    DnsPacket {
        id: req.id,
        flags,
        questions: req.questions.clone(),
        answers: Vec::new(),
        authorities: Vec::new(),
        additionals: Vec::new(),
        edns_payload: req.edns_payload,
        want_dnssec: req.want_dnssec,
    }
}

pub fn make_formerr_short(qid: u16) -> Vec<u8> {
    let mut out = [0u8; 12];
    out[0..2].copy_from_slice(&qid.to_be_bytes());
    out[2..4].copy_from_slice(&(FLAG_QR | RCODE_FORMERR).to_be_bytes());
    out.to_vec()
}

pub fn make_upstream_query(
    qname_canon: &str,
    qtype: u16,
    qclass: u16,
    rd_cd_flags: u16,
    want_dnssec: bool,
) -> (u16, Vec<u8>) {
    let mut rnd = [0u8; 2];
    let _ = getrandom::fill(&mut rnd);
    let qid = u16::from_be_bytes(rnd);
    let flags = rd_cd_flags & (FLAG_RD | FLAG_CD);

    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&qid.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // qdcount = 1
    out.extend_from_slice(&0u16.to_be_bytes()); // ancount = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // nscount = 0
    out.extend_from_slice(&1u16.to_be_bytes()); // arcount = 1 (EDNS0 OPT)

    let _ = write_name(qname_canon, &mut out);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&qclass.to_be_bytes());

    // EDNS0 OPT RR: root name (0x00), type 41, payload 1232, ttl (DO bit if want_dnssec), rdlen 0
    out.push(0);
    out.extend_from_slice(&TYPE_OPT.to_be_bytes());
    out.extend_from_slice(&1232u16.to_be_bytes());
    let opt_ttl: u32 = if want_dnssec { 0x0000_8000 } else { 0 };
    out.extend_from_slice(&opt_ttl.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    (qid, out)
}

/// Fast pure-Rust domain normalization for ASCII hostnames (zero Python `idna` calls).
/// Returns `Ok(Some(norm))` for valid ASCII, `Ok(None)` if non-ASCII/punycode needs UTS46,
/// or `Err(())` if syntactically invalid.
pub fn normalize_domain_fast_ascii(raw: &str) -> Result<Option<String>, ()> {
    let s = raw.trim().trim_end_matches('.');
    if s.is_empty() || s.len() > 253 {
        return Err(());
    }
    if !s.is_ascii() {
        return Ok(None);
    }
    let lower = s.to_ascii_lowercase();
    if lower.contains("xn--") {
        return Ok(None);
    }
    let mut label_count = 0usize;
    for label in lower.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(());
        }
        let b = label.as_bytes();
        if b[0] == b'-' || b[b.len() - 1] == b'-' {
            return Err(());
        }
        if !b.iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-') {
            return Err(());
        }
        label_count += 1;
    }
    if label_count < 2 {
        return Err(());
    }
    Ok(Some(lower))
}

#[inline]
pub fn is_reverse_ptr(q: &DnsQuestion) -> bool {
    if q.qtype != TYPE_PTR {
        return false;
    }
    let n = q.qname_canon.as_str();
    n == "in-addr.arpa."
        || n.ends_with(".in-addr.arpa.")
        || n == "ip6.arpa."
        || n.ends_with(".ip6.arpa.")
}

// ============================================================================
// Pure-Rust Upstream Resolver + LRU Cache (`NativeResolver`)
// ============================================================================

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct CacheKey {
    qname_canon: String,
    qtype: u16,
    qclass: u16,
    flags: u16,
    want_dnssec: bool,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    inserted: f64,
    expires: f64,
    packet: DnsPacket,
    order_id: u64,
}

struct LruDnsCache {
    map: HashMap<CacheKey, CacheEntry>,
    order: VecDeque<(CacheKey, u64)>,
    next_id: u64,
}

impl LruDnsCache {
    fn new() -> Self {
        Self {
            map: HashMap::with_capacity(256),
            order: VecDeque::with_capacity(256),
            next_id: 1,
        }
    }

    fn get_fresh(&mut self, key: &CacheKey, now: f64) -> Option<(f64, DnsPacket)> {
        let entry = self.map.get_mut(key)?;
        if now >= entry.expires {
            self.map.remove(key);
            return None;
        }
        // Touch LRU order
        let oid = self.next_id;
        self.next_id += 1;
        entry.order_id = oid;
        self.order.push_back((key.clone(), oid));
        Some((entry.inserted, entry.packet.clone()))
    }

    fn insert(&mut self, key: CacheKey, inserted: f64, expires: f64, packet: DnsPacket, capacity: usize) {
        if capacity == 0 {
            return;
        }
        let oid = self.next_id;
        self.next_id += 1;
        self.map.insert(
            key.clone(),
            CacheEntry {
                inserted,
                expires,
                packet,
                order_id: oid,
            },
        );
        self.order.push_back((key, oid));
        while self.map.len() > capacity {
            if let Some((old_k, old_oid)) = self.order.pop_front() {
                if let Some(cur) = self.map.get(&old_k) {
                    if cur.order_id == old_oid {
                        self.map.remove(&old_k);
                    }
                }
            } else {
                break;
            }
        }
        // Compact stale queue entries occasionally
        if self.order.len() > capacity.saturating_mul(4).max(64) {
            self.order.retain(|(k, oid)| {
                self.map.get(k).is_some_and(|e| e.order_id == *oid)
            });
        }
    }
}

pub struct ResolverCore {
    pub address: IpAddr,
    pub port: u16,
    pub timeout: f64,
    pub capacity: usize,
    start: Instant,
    cache: Mutex<LruDnsCache>,
}

impl ResolverCore {
    pub fn new(address: IpAddr, port: u16, timeout: f64, capacity: usize) -> Self {
        Self {
            address,
            port,
            timeout,
            capacity,
            start: Instant::now(),
            cache: Mutex::new(LruDnsCache::new()),
        }
    }

    #[inline]
    pub fn monotonic_now(&self) -> f64 {
        self.start.elapsed().as_secs_f64()
    }

    /// Resolve a single canonical question completely outside the Python GIL.
    pub fn resolve_question(
        &self,
        qname_canon: &str,
        qtype: u16,
        qclass: u16,
        req_flags: u16,
        want_dnssec: bool,
        now_override: Option<f64>,
    ) -> Result<DnsPacket, String> {
        let rd_cd = req_flags & (FLAG_RD | FLAG_CD);
        let key = CacheKey {
            qname_canon: qname_canon.to_string(),
            qtype,
            qclass,
            flags: rd_cd,
            want_dnssec,
        };
        let now_start = now_override.unwrap_or_else(|| self.monotonic_now());

        if self.capacity > 0 {
            let hit = {
                let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                guard.get_fresh(&key, now_start)
            };
            if let Some((inserted, mut cached_pkt)) = hit {
                let age = (now_start - inserted).max(0.0) as u32;
                cached_pkt.subtract_ttl_age(age);
                return Ok(cached_pkt);
            }
        }

        let (qid, query_wire) = make_upstream_query(qname_canon, qtype, qclass, rd_cd, want_dnssec);
        let target = SocketAddr::new(self.address, self.port);
        let timeout_dur = Duration::from_secs_f64(self.timeout.max(0.005));
        let deadline = Instant::now() + timeout_dur;

        // 1. UDP upstream query
        let bind_addr: SocketAddr = match self.address {
            IpAddr::V4(ip) if ip.is_loopback() => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            IpAddr::V6(_) => "[::]:0".parse().unwrap(),
        };
        let sock = UdpSocket::bind(bind_addr).map_err(|e| format!("UDP bind failed: {e}"))?;
        sock.send_to(&query_wire, target)
            .map_err(|e| format!("UDP send failed: {e}"))?;

        let mut buf = [0u8; 4096];
        let mut resp_pkt = loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err("DNS upstream UDP timeout".to_string());
            }
            let _ = sock.set_read_timeout(Some(rem));
            match sock.recv_from(&mut buf) {
                Ok((n, src)) => {
                    if src != target {
                        continue;
                    }
                    if let Ok(pkt) = parse_packet(&buf[..n]) {
                        if pkt.id == qid && pkt.is_response() {
                            break pkt;
                        }
                    }
                }
                Err(e) => return Err(format!("DNS upstream UDP recv failed: {e}")),
            }
        };

        // 2. TCP fallback on TC (truncated)
        if (resp_pkt.flags & FLAG_TC) != 0 {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err("DNS upstream TCP timeout".to_string());
            }
            let mut stream = TcpStream::connect_timeout(&target, rem)
                .map_err(|e| format!("DNS TCP connect failed: {e}"))?;
            let _ = stream.set_read_timeout(Some(rem));
            let _ = stream.set_write_timeout(Some(rem));
            let len_be = (query_wire.len() as u16).to_be_bytes();
            let mut framed = Vec::with_capacity(2 + query_wire.len());
            framed.extend_from_slice(&len_be);
            framed.extend_from_slice(&query_wire);
            stream
                .write_all(&framed)
                .map_err(|e| format!("DNS TCP write failed: {e}"))?;
            let mut hdr = [0u8; 2];
            stream
                .read_exact(&mut hdr)
                .map_err(|e| format!("DNS TCP read len failed: {e}"))?;
            let resp_len = u16::from_be_bytes(hdr) as usize;
            let mut tcp_buf = vec![0u8; resp_len];
            stream
                .read_exact(&mut tcp_buf)
                .map_err(|e| format!("DNS TCP read body failed: {e}"))?;
            resp_pkt = parse_packet(&tcp_buf).map_err(|e| format!("DNS TCP parse failed: {e}"))?;
        }

        // 3. Cache positive NOERROR answers
        if resp_pkt.rcode() == RCODE_NOERROR && !resp_pkt.answers.is_empty() && self.capacity > 0 {
            let min_ttl = resp_pkt.min_ttl();
            if min_ttl > 0 {
                let now_c = now_override.unwrap_or_else(|| self.monotonic_now());
                let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                guard.insert(
                    key,
                    now_c,
                    now_c + min_ttl as f64,
                    resp_pkt.clone(),
                    self.capacity,
                );
            }
        }

        Ok(resp_pkt)
    }
}

#[pyclass]
pub struct NativeResolver {
    pub core: Arc<ResolverCore>,
    pub custom_clock: Option<Py<PyAny>>,
}

impl NativeResolver {
    pub fn read_now(&self, py: Python<'_>) -> PyResult<Option<f64>> {
        match &self.custom_clock {
            None => Ok(None),
            Some(cb) => {
                let v: f64 = cb.bind(py).call0()?.extract()?;
                Ok(Some(v))
            }
        }
    }
}

/// Build a CNAME-rewritten SafeSearch response purely in Rust.
pub fn build_safesearch_rewrite(
    req: &DnsPacket,
    target: &str,
    upstream: &ResolverCore,
    now_override: Option<f64>,
) -> Result<DnsPacket, String> {
    let mut resp = make_response_base(req, RCODE_NOERROR);
    let q = &req.questions[0];
    if q.qtype != TYPE_A && q.qtype != TYPE_AAAA && q.qtype != TYPE_CNAME {
        return Ok(resp);
    }
    let mut target_fqdn = target.trim().to_ascii_lowercase();
    if !target_fqdn.ends_with('.') {
        target_fqdn.push('.');
    }
    let mut cname_rdata = Vec::with_capacity(target_fqdn.len() + 2);
    write_name(&target_fqdn, &mut cname_rdata).map_err(|e| e.to_string())?;

    if q.qtype == TYPE_CNAME {
        resp.answers.push(DnsRr {
            name: q.qname_orig.clone(),
            rtype: TYPE_CNAME,
            rclass: CLASS_IN,
            ttl: TIMED_TTL,
            rdata: cname_rdata,
        });
        return Ok(resp);
    }

    let mapped = upstream.resolve_question(
        &target_fqdn,
        q.qtype,
        CLASS_IN,
        FLAG_RD,
        false,
        now_override,
    )?;
    resp.set_rcode(mapped.rcode());
    if mapped.rcode() == RCODE_NOERROR {
        resp.answers.push(DnsRr {
            name: q.qname_orig.clone(),
            rtype: TYPE_CNAME,
            rclass: CLASS_IN,
            ttl: TIMED_TTL,
            rdata: cname_rdata,
        });
        resp.answers.extend(mapped.answers);
    }
    Ok(resp)
}

// ============================================================================
// Native Rust UDP + TCP DNS Listeners (`NativeDnsListeners`)
// ============================================================================

#[pyclass(frozen)]
pub struct NativeDnsListeners {
    pub port: u16,
    stop: Arc<AtomicBool>,
    handles: Mutex<Vec<JoinHandle<()>>>,
}

impl NativeDnsListeners {
    pub fn bind_and_start(
        port: u16,
        proxy_py: Py<PyAny>,
    ) -> Result<Self, (Option<i32>, String)> {
        let mut candidates: Vec<u16> = if port != 0 {
            vec![port]
        } else {
            let mut v = Vec::with_capacity(16);
            v.push(0);
            let mut rnd = [0u8; 30];
            let _ = getrandom::fill(&mut rnd);
            for chunk in rnd.chunks_exact(2) {
                let raw = u16::from_be_bytes([chunk[0], chunk[1]]);
                let p = 49152 + (raw % (65535 - 49152));
                if !v.contains(&p) {
                    v.push(p);
                }
            }
            v
        };

        let mut bound_pair: Option<(UdpSocket, TcpListener, u16)> = None;
        let mut last_err: Option<(Option<i32>, String)> = None;

        for (idx, cand) in candidates.drain(..).enumerate() {
            let udp = match UdpSocket::bind(("127.0.0.1", cand)) {
                Ok(s) => s,
                Err(e) => {
                    let code = e.raw_os_error();
                    let conflict = matches!(code, Some(10013 | 10048 | 13 | 98));
                    last_err = Some((code, e.to_string()));
                    if !conflict || port != 0 || idx >= 15 {
                        return Err(last_err.unwrap());
                    }
                    continue;
                }
            };
            let selected = match udp.local_addr() {
                Ok(a) => a.port(),
                Err(e) => {
                    return Err((e.raw_os_error(), e.to_string()));
                }
            };
            match TcpListener::bind(("127.0.0.1", selected)) {
                Ok(tcp) => {
                    bound_pair = Some((udp, tcp, selected));
                    break;
                }
                Err(e) => {
                    drop(udp);
                    let code = e.raw_os_error();
                    let conflict = matches!(code, Some(10013 | 10048 | 13 | 98));
                    last_err = Some((code, e.to_string()));
                    if !conflict || port != 0 || idx >= 15 {
                        return Err(last_err.unwrap());
                    }
                }
            }
        }

        let (udp, tcp, selected_port) = bound_pair
            .ok_or_else(|| last_err.unwrap_or((None, "Failed to bind DNS listeners".to_string())))?;

        let _ = udp.set_read_timeout(Some(Duration::from_millis(50)));
        let _ = tcp.set_nonblocking(true);

        let stop = Arc::new(AtomicBool::new(false));
        let active_workers = Arc::new(AtomicUsize::new(0));
        let proxy_arc = Arc::new(proxy_py);

        // UDP listener thread
        let stop_u = Arc::clone(&stop);
        let workers_u = Arc::clone(&active_workers);
        let proxy_u = Arc::clone(&proxy_arc);
        let udp_handle = thread::Builder::new()
            .name("ogk-dns-udp".to_string())
            .spawn(move || {
                let mut buf = [0u8; 4096];
                while !stop_u.load(Ordering::Relaxed) {
                    match udp.recv_from(&mut buf) {
                        Ok((n, peer)) => {
                            if workers_u.load(Ordering::Relaxed) >= 32 {
                                continue;
                            }
                            let pkt = buf[..n].to_vec();
                            let Ok(sock_clone) = udp.try_clone() else {
                                continue;
                            };
                            let p_ref = Arc::clone(&proxy_u);
                            let w_ref = Arc::clone(&workers_u);
                            w_ref.fetch_add(1, Ordering::Relaxed);
                            let _ = thread::Builder::new()
                                .name("ogk-dns-w".to_string())
                                .spawn(move || {
                                    let resp = dispatch_proxy_answer(&p_ref, &pkt, false);
                                    if !resp.is_empty() {
                                        let _ = sock_clone.send_to(&resp, peer);
                                    }
                                    w_ref.fetch_sub(1, Ordering::Relaxed);
                                });
                        }
                        Err(ref e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) => {}
                        Err(_) => {
                            if stop_u.load(Ordering::Relaxed) {
                                break;
                            }
                            thread::sleep(Duration::from_millis(5));
                        }
                    }
                }
            })
            .map_err(|e| (e.raw_os_error(), e.to_string()))?;

        // TCP listener thread
        let stop_t = Arc::clone(&stop);
        let workers_t = Arc::clone(&active_workers);
        let proxy_t = Arc::clone(&proxy_arc);
        let tcp_handle = thread::Builder::new()
            .name("ogk-dns-tcp".to_string())
            .spawn(move || {
                while !stop_t.load(Ordering::Relaxed) {
                    match tcp.accept() {
                        Ok((mut stream, _peer)) => {
                            if workers_t.load(Ordering::Relaxed) >= 32 {
                                drop(stream);
                                continue;
                            }
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
                            let p_ref = Arc::clone(&proxy_t);
                            let w_ref = Arc::clone(&workers_t);
                            w_ref.fetch_add(1, Ordering::Relaxed);
                            let _ = thread::Builder::new()
                                .name("ogk-dns-tw".to_string())
                                .spawn(move || {
                                    for _ in 0..32 {
                                        let mut hdr = [0u8; 2];
                                        if stream.read_exact(&mut hdr).is_err() {
                                            break;
                                        }
                                        let len = u16::from_be_bytes(hdr) as usize;
                                        let mut wire = vec![0u8; len];
                                        if stream.read_exact(&mut wire).is_err() {
                                            break;
                                        }
                                        let resp = dispatch_proxy_answer(&p_ref, &wire, true);
                                        if resp.is_empty() {
                                            break;
                                        }
                                        let mut frame = Vec::with_capacity(2 + resp.len());
                                        frame.extend_from_slice(&(resp.len() as u16).to_be_bytes());
                                        frame.extend_from_slice(&resp);
                                        if stream.write_all(&frame).is_err() {
                                            break;
                                        }
                                    }
                                    w_ref.fetch_sub(1, Ordering::Relaxed);
                                });
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => {
                            if stop_t.load(Ordering::Relaxed) {
                                break;
                            }
                            thread::sleep(Duration::from_millis(10));
                        }
                    }
                }
            })
            .map_err(|e| (e.raw_os_error(), e.to_string()))?;

        Ok(Self {
            port: selected_port,
            stop,
            handles: Mutex::new(vec![udp_handle, tcp_handle]),
        })
    }

    pub fn shutdown_sync(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let handles: Vec<JoinHandle<()>> = {
            let mut guard = self.handles.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        for h in handles {
            let _ = h.join();
        }
    }
}

fn dispatch_proxy_answer(proxy_py: &Py<PyAny>, wire: &[u8], tcp: bool) -> Vec<u8> {
    Python::attach(|py| {
        let proxy = proxy_py.bind(py);
        // Fast path: if proxy is a DNSProxy with `_native_proxy`, invoke our pure-Rust answer function directly.
        if let Ok(has_native) = proxy.hasattr("_ogk_native_dns_proxy") {
            if has_native {
                if let Ok(res) = crate::agent_net::dns_proxy_answer_bytes(py, proxy, wire, tcp) {
                    return res;
                }
                return Vec::new();
            }
        }
        // Compatibility path (e.g. `LabResolver` in test_f2.py)
        let kw = pyo3::types::PyDict::new(py);
        let _ = kw.set_item("tcp", tcp);
        let py_wire = pyo3::types::PyBytes::new(py, wire);
        match proxy.call_method("answer", (py_wire,), Some(&kw)) {
            Ok(out) => crate::json_jcs::extract_bytes_like(&out).unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_wire_parse_serialize_and_ttl_clamp() {
        let (qid, qwire) = make_upstream_query("KHANACADEMY.org.", TYPE_A, CLASS_IN, FLAG_RD, false);
        let parsed = parse_packet(&qwire).unwrap();
        assert_eq!(parsed.id, qid);
        assert_eq!(parsed.questions.len(), 1);
        assert_eq!(parsed.questions[0].qname_canon, "khanacademy.org.");
        assert_eq!(parsed.edns_payload, 1232);

        let mut resp = make_response_base(&parsed, RCODE_NOERROR);
        resp.answers.push(DnsRr {
            name: "khanacademy.org.".to_string(),
            rtype: TYPE_A,
            rclass: CLASS_IN,
            ttl: 120,
            rdata: vec![192, 0, 2, 1],
        });
        resp.clamp_ttls(30);
        assert_eq!(resp.answers[0].ttl, 30);
        resp.subtract_ttl_age(12);
        assert_eq!(resp.answers[0].ttl, 18);

        let wire = serialize_packet(&resp, 1232);
        let roundtrip = parse_packet(&wire).unwrap();
        assert_eq!(roundtrip.answers.len(), 1);
        assert_eq!(roundtrip.answers[0].ttl, 18);
        assert_eq!(roundtrip.answers[0].rdata, vec![192, 0, 2, 1]);
    }

    #[test]
    fn fast_ascii_domain_normalization() {
        assert_eq!(
            normalize_domain_fast_ascii("KHANACADEMY.org."),
            Ok(Some("khanacademy.org".to_string()))
        );
        assert_eq!(normalize_domain_fast_ascii("xn--bcher-kva.example"), Ok(None));
        assert_eq!(normalize_domain_fast_ascii("localhost"), Err(()));
        assert_eq!(normalize_domain_fast_ascii("-bad.com"), Err(()));
    }
}
