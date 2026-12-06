//! One-off GeoIP membership diagnostic; not linked into the client.
use std::{
    fs::{self, File},
    hint::black_box,
    io::BufReader,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
    time::Instant,
};

use maxminddb::{Reader, path};
use prost::Message;

mod routing;
include!("dat_index.rs");

fn dat_load(file: &Path) -> China {
    China::decode(BufReader::new(File::open(file).unwrap())).unwrap()
}

fn mmdb_cn<S: AsRef<[u8]>>(reader: &Reader<S>, ip: IpAddr) -> bool {
    let result = reader.lookup(ip).unwrap();
    let code: Option<&str> = result.decode_path(&path!["country", "iso_code"]).unwrap();
    code == Some("CN")
}

fn random(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

fn random128(state: &mut u64) -> u128 {
    (u128::from(random(state)) << 64) | u128::from(random(state))
}

fn samples(china: &China, ipv6: bool) -> Vec<IpAddr> {
    let ranges = if ipv6 { &china.v6 } else { &china.v4 };
    let ip = |value| {
        if ipv6 {
            IpAddr::V6(Ipv6Addr::from(value))
        } else {
            IpAddr::V4(Ipv4Addr::from(value as u32))
        }
    };
    let mut seed = 0x82b76e154afc92d1;
    let mut result = Vec::with_capacity(20_000);
    for _ in 0..10_000 {
        let (first, last) = ranges[random(&mut seed) as usize % ranges.len()];
        result.push(ip(first + random128(&mut seed) % (last - first + 1)));
        loop {
            let value = if ipv6 {
                (random128(&mut seed) & ((1u128 << 125) - 1)) | (1u128 << 125)
            } else {
                u128::from(random(&mut seed) as u32)
            };
            let addr = ip(value);
            if !china.matches(addr) {
                result.push(addr);
                break;
            }
        }
    }
    for i in (1..result.len()).rev() {
        let j = random(&mut seed) as usize % (i + 1);
        result.swap(i, j);
    }
    result
}

fn timed(ips: &[IpAddr], lookup: impl Fn(IpAddr) -> bool) -> f64 {
    let start = Instant::now();
    let mut hits = 0usize;
    for _ in 0..20 {
        for &ip in ips {
            hits += usize::from(black_box(lookup(black_box(ip))));
        }
    }
    black_box(hits);
    start.elapsed().as_secs_f64() * 1e9 / (20 * ips.len()) as f64
}

fn median(values: &mut [f64]) -> f64 {
    values.sort_by(f64::total_cmp);
    values[values.len() / 2]
}

fn compare(directory: &Path, dat_name: &str, mm_name: &str) {
    let dat_path = directory.join(dat_name);
    let mm_path = directory.join(mm_name);
    let mut load_dat = Vec::new();
    let mut load_mm = Vec::new();
    let mut load_map = Vec::new();
    for _ in 0..7 {
        let start = Instant::now();
        let dat = black_box(dat_load(&dat_path));
        load_dat.push(start.elapsed().as_secs_f64() * 1000.0);
        drop(dat);
        let start = Instant::now();
        let mm = black_box(Reader::open_readfile(&mm_path).unwrap());
        load_mm.push(start.elapsed().as_secs_f64() * 1000.0);
        drop(mm);
        let start = Instant::now();
        // SAFETY: the verified fixture is immutable for the lifetime of the mapping.
        let map = unsafe { memmap2::Mmap::map(&File::open(&mm_path).unwrap()).unwrap() };
        let mapped = black_box(Reader::from_source(map).unwrap());
        load_map.push(start.elapsed().as_secs_f64() * 1000.0);
        drop(mapped);
    }
    let dat = dat_load(&dat_path);
    let mm = Reader::open_readfile(&mm_path).unwrap();
    // SAFETY: the verified fixture is immutable throughout the benchmark.
    let map = unsafe { memmap2::Mmap::map(&File::open(&mm_path).unwrap()).unwrap() };
    let mapped = Reader::from_source(map).unwrap();
    let compact: Vec<(u32, u32)> = dat.v4.iter().map(|&(a,b)| (a as u32,b as u32)).collect();
    let compact_cn = |ip: IpAddr| match ip {
        IpAddr::V4(ip) => {
            let ip = u32::from(ip);
            let n = compact.partition_point(|&(first, _)| first <= ip);
            n > 0 && ip <= compact[n-1].1
        }
        IpAddr::V6(_) => dat.matches(ip),
    };
    println!("\n## {dat_name} vs {mm_name}\n");
    println!("DAT file: {} B; MMDB file: {} B", fs::metadata(&dat_path).unwrap().len(), fs::metadata(&mm_path).unwrap().len());
    println!("\nMerged CN ranges: IPv4 {}, IPv6 {}.", dat.v4.len(), dat.v6.len());
    println!("DAT allocated range storage: {} B; compact IPv4 variant: {} B.", (dat.v4.capacity()+dat.v6.capacity())*size_of::<(u128,u128)>(), compact.capacity()*size_of::<(u32,u32)>()+dat.v6.capacity()*size_of::<(u128,u128)>());
    println!("\nWarm file-cache open/build median (ms): DAT {:.3}, MMDB read {:.3}, MMDB mmap {:.3}.", median(&mut load_dat), median(&mut load_mm), median(&mut load_map));
    println!("\n| Family | Sample mismatches | DAT ns/IP | Compact DAT ns/IP | MMDB read ns/IP | MMDB mmap ns/IP |");
    println!("|---|---:|---:|---:|---:|---:|");
    for ipv6 in [false,true] {
        let ips = samples(&dat, ipv6);
        let mut mismatches = 0;
        for &ip in &ips {
            let expected = dat.matches(ip);
            let actual = mmdb_cn(&mm, ip);
            assert_eq!(actual, mmdb_cn(&mapped, ip));
            assert_eq!(expected, compact_cn(ip));
            if actual != expected {
                if mismatches < 5 { eprintln!("Membership mismatch: {ip}, DAT={expected}, MMDB={actual}"); }
                mismatches += 1;
            }
        }
        // Preflight above warms all four lookup implementations; rotate timing order.
        let mut times = [Vec::new(),Vec::new(),Vec::new(),Vec::new()];
        for round in 0..7 {
            for offset in 0..4 {
                let kind = (round + offset) % 4;
                let ns = match kind {
                    0 => timed(&ips, |ip| dat.matches(ip)),
                    1 => timed(&ips, compact_cn),
                    2 => timed(&ips, |ip| mmdb_cn(&mm, ip)),
                    _ => timed(&ips, |ip| mmdb_cn(&mapped, ip)),
                };
                times[kind].push(ns);
            }
        }
        let med = times.each_mut().map(|v| median(v));
        println!("| IPv{} | {mismatches}/{} | {:.2} | {:.2} | {:.2} | {:.2} |", if ipv6 {6} else {4}, ips.len(), med[0],med[1],med[2],med[3]);
        eprintln!("IPv{} raw ns/IP batches (DAT, compact, MMDB read, MMDB mmap): {times:?}", if ipv6 {6} else {4});
    }
    println!("\nTimes exclude DNS, routing policy, address parsing and transport. Range bytes are not process RSS; mmap residency is not measured.");
}

fn main() {
    let directory = std::env::args_os().nth(1).unwrap();
    let directory = Path::new(&directory);
    println!("# GeoIP membership benchmark\n\nUpstream revision: f056ef9baa0cfd2709f941d1eeabb72a136ca9a3; maxminddb 0.33.0.");
    println!("20,000 shuffled queries per family (50% DAT CN hits), 20 passes per batch, median of seven batches. Mismatches indicate dataset differences, not a fair identical-policy comparison.");
    compare(directory, "geoip-only-cn-private.dat", "Country-only-cn-private.mmdb");
    compare(directory, "geoip.dat", "Country-without-asn.mmdb");
}
