//! vanity-ssh: Generate SSH public keys containing a desired string.
//!
//! OpenSSH public key format (RFC 4253 / PROTOCOL):
//!   <keytype> <base64(wire-format)> [comment]
//!
//! Wire format for RSA:
//!   [u32 len][string "ssh-rsa"][u32 len][mpint e][u32 len][mpint n]
//!
//! Wire format for ED25519:
//!   [u32 len][string "ssh-ed25519"][u32 len][32-byte pubkey]
//!
//! The base64 of the wire format is what we search for the vanity string in.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::io::{self, Write};

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use rand::RngCore;
use rsa::{RsaPrivateKey, traits::PublicKeyParts};

// ── OpenSSH wire-format helpers ──────────────────────────────────────────────

fn write_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn write_bytes(buf: &mut Vec<u8>, data: &[u8]) {
    write_u32(buf, data.len() as u32);
    buf.extend_from_slice(data);
}

/// Encode a big-endian unsigned integer as an SSH mpint (no leading sign byte
/// unless the high bit is set, in which case we prepend 0x00).
fn mpint_bytes(n: &rsa::BigUint) -> Vec<u8> {
    let raw = n.to_bytes_be();
    if raw.is_empty() {
        return vec![0u8];
    }
    if raw[0] & 0x80 != 0 {
        let mut out = Vec::with_capacity(raw.len() + 1);
        out.push(0x00);
        out.extend_from_slice(&raw);
        out
    } else {
        raw
    }
}

/// Build the OpenSSH wire-format blob for an RSA public key.
fn rsa_pubkey_blob(pubkey: &rsa::RsaPublicKey) -> Vec<u8> {
    let mut buf = Vec::new();
    write_bytes(&mut buf, b"ssh-rsa");
    write_bytes(&mut buf, &mpint_bytes(pubkey.e()));
    write_bytes(&mut buf, &mpint_bytes(pubkey.n()));
    buf
}

/// Build the OpenSSH wire-format blob for an ED25519 public key.
fn ed25519_pubkey_blob(pubkey_bytes: &[u8; 32]) -> Vec<u8> {
    let mut buf = Vec::new();
    write_bytes(&mut buf, b"ssh-ed25519");
    write_bytes(&mut buf, pubkey_bytes);
    buf
}

/// Format a full OpenSSH public key line.
fn format_pubkey(key_type: &str, blob: &[u8], comment: &str) -> String {
    format!("{} {} {}", key_type, B64.encode(blob), comment)
}

// ── Feasibility estimation ───────────────────────────────────────────────────

/// Base64 alphabet has 64 characters. The probability that a random base64
/// string of sufficient length contains `pattern` starting at any given
/// position is (1/64)^len. The number of positions to check in a typical
/// public key blob is roughly (total_b64_chars - pattern_len + 1).
///
/// Run a short benchmark (1 second, all threads) to measure actual key
/// generation throughput on this host, returned as total keys/sec.
fn benchmark_keygen(key_type: KeyType, num_threads: usize) -> f64 {
    let bench_dur = Duration::from_secs(1);
    let counter = Arc::new(AtomicU64::new(0));
    let stop    = Arc::new(AtomicBool::new(false));

    let mut handles = vec![];
    for _ in 0..num_threads {
        let counter = Arc::clone(&counter);
        let stop    = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            let mut rng = rand::thread_rng();
            loop {
                if stop.load(Ordering::Relaxed) { break; }
                match key_type {
                    KeyType::Ed25519 => {
                        use ed25519_dalek::SigningKey;
                        let mut seed = [0u8; 32];
                        rng.fill_bytes(&mut seed);
                        let sk = SigningKey::from_bytes(&seed);
                        let _ = sk.verifying_key();
                    }
                    KeyType::Rsa1024 => { let _ = RsaPrivateKey::new(&mut rng, 1024); }
                    KeyType::Rsa2048 => { let _ = RsaPrivateKey::new(&mut rng, 2048); }
                }
                counter.fetch_add(1, Ordering::Relaxed);
            }
        });
        handles.push(handle);
    }

    std::thread::sleep(bench_dur);
    stop.store(true, Ordering::SeqCst);
    for h in handles { let _ = h.join(); }

    counter.load(Ordering::Relaxed) as f64 / bench_dur.as_secs_f64()
}

/// We return an estimated number of keys to try and a human-readable estimate,
/// using a measured rate (keys/sec across all threads) from benchmark_keygen.
fn estimate_feasibility(pattern: &str, key_type: KeyType, num_threads: usize, measured_rate: f64) -> (f64, String) {
    let pat_len = pattern.len();

    // Approximate base64-encoded blob length for each key type
    let blob_b64_len: usize = match key_type {
        KeyType::Rsa1024 => 216,  // ~162 bytes → ~216 b64 chars
        KeyType::Rsa2048 => 392,  // ~294 bytes → ~392 b64 chars
        KeyType::Ed25519 => 68,   // ~51 bytes  → ~68 b64 chars
    };

    if pat_len >= blob_b64_len {
        return (f64::INFINITY, "Pattern is longer than the key blob — impossible.".to_string());
    }

    let positions = (blob_b64_len - pat_len + 1) as f64;
    // P(match at one position) = (1/64)^pat_len
    // P(no match in all positions) = (1 - (1/64)^pat_len)^positions
    // Expected keys until first match = 1 / P(at least one match)
    let p_single = (1.0_f64 / 64.0_f64).powi(pat_len as i32);
    let p_hit = 1.0 - (1.0 - p_single).powf(positions);
    let expected = 1.0 / p_hit;

    let seconds = expected / measured_rate;
    let time_str = human_duration(seconds);

    let msg = format!(
        "  Pattern length : {}\n  Key type       : {}\n  Threads        : {}\n  Search space   : ~{:.2e} keys expected\n  Measured rate  : ~{:.0} keys/sec ({} threads)\n  Est. time      : {}",
        pat_len,
        key_type.name(),
        num_threads,
        expected,
        measured_rate,
        num_threads,
        time_str
    );
    (expected, msg)
}

fn human_duration(secs: f64) -> String {
    if secs < 60.0 {
        format!("{:.1} seconds", secs)
    } else if secs < 3600.0 {
        format!("{:.1} minutes", secs / 60.0)
    } else if secs < 86400.0 {
        format!("{:.1} hours", secs / 3600.0)
    } else if secs < 86400.0 * 365.0 {
        format!("{:.1} days", secs / 86400.0)
    } else {
        format!("{:.2e} years", secs / (86400.0 * 365.0))
    }
}

// ── Key types ────────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug)]
enum KeyType {
    Rsa1024,
    Rsa2048,
    Ed25519,
}

impl KeyType {
    fn name(&self) -> &'static str {
        match self {
            KeyType::Rsa1024 => "RSA-1024",
            KeyType::Rsa2048 => "RSA-2048",
            KeyType::Ed25519 => "ED25519",
        }
    }
}



// ── OpenSSH private key serialisation (unencrypted) ──────────────────────────
//
// Format: https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.key

fn openssh_private_key_wrap(private_blob: Vec<u8>) -> String {
    let b64 = B64.encode(&private_blob);
    // PEM-style with 70-char line wrapping
    let wrapped: String = b64
        .as_bytes()
        .chunks(70)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
        wrapped
    )
}

fn openssh_ed25519_private_key(
    signing_key: &ed25519_dalek::SigningKey,
    pub_bytes: &[u8; 32],
    comment: &str,
) -> String {
    // OpenSSH private key blob layout:
    // "openssh-key-v1\0"
    // string cipher ("none")
    // string kdf ("none")
    // string kdf options ("")
    // u32    number of keys (1)
    // string public key blob
    // string private key section
    //
    // Private key section (unencrypted):
    // u32   checkint  (same value twice)
    // -- per key --
    // string key_type
    // string pub_bytes (32)
    // string priv_bytes (64: seed+pub)
    // string comment
    // padding bytes 1,2,3,...

    let pub_blob = ed25519_pubkey_blob(pub_bytes);

    // Build private section
    let checkint: u32 = rand::random();
    let mut priv_section = Vec::new();
    write_u32(&mut priv_section, checkint);
    write_u32(&mut priv_section, checkint);
    write_bytes(&mut priv_section, b"ssh-ed25519");
    write_bytes(&mut priv_section, pub_bytes);
    // OpenSSH stores the full 64-byte keypair (seed || pub)
    let full_priv: Vec<u8> = signing_key
        .to_bytes()
        .iter()
        .chain(pub_bytes.iter())
        .copied()
        .collect();
    write_bytes(&mut priv_section, &full_priv);
    write_bytes(&mut priv_section, comment.as_bytes());
    // Padding
    let mut pad: u8 = 1;
    while priv_section.len() % 8 != 0 {
        priv_section.push(pad);
        pad = pad.wrapping_add(1);
    }

    let mut blob = Vec::new();
    blob.extend_from_slice(b"openssh-key-v1\0");
    write_bytes(&mut blob, b"none");   // cipher
    write_bytes(&mut blob, b"none");   // kdf
    write_bytes(&mut blob, b"");       // kdf options
    write_u32(&mut blob, 1);           // num keys
    write_bytes(&mut blob, &pub_blob);
    write_bytes(&mut blob, &priv_section);

    openssh_private_key_wrap(blob)
}

fn openssh_rsa_private_key(priv_key: &RsaPrivateKey, comment: &str) -> String {
    use rsa::traits::PrivateKeyParts;

    let pub_key = rsa::RsaPublicKey::from(priv_key);
    let pub_blob = rsa_pubkey_blob(&pub_key);

    let checkint: u32 = rand::random();
    let mut priv_section = Vec::new();
    write_u32(&mut priv_section, checkint);
    write_u32(&mut priv_section, checkint);
    write_bytes(&mut priv_section, b"ssh-rsa");

    // RSA private key fields in OpenSSH order: n, e, d, iqmp, p, q
    write_bytes(&mut priv_section, &mpint_bytes(pub_key.n()));
    write_bytes(&mut priv_section, &mpint_bytes(pub_key.e()));
    write_bytes(&mut priv_section, &mpint_bytes(priv_key.d()));

    // iqmp = q^-1 mod p
    let primes = priv_key.primes();
    let (p, q) = (&primes[0], &primes[1]);
    // Compute iqmp using modular inverse (num-bigint / rsa crate internals)
    let iqmp = mod_inverse(q, p);
    write_bytes(&mut priv_section, &mpint_bytes(&iqmp));
    write_bytes(&mut priv_section, &mpint_bytes(p));
    write_bytes(&mut priv_section, &mpint_bytes(q));
    write_bytes(&mut priv_section, comment.as_bytes());

    // Padding
    let mut pad: u8 = 1;
    while priv_section.len() % 8 != 0 {
        priv_section.push(pad);
        pad = pad.wrapping_add(1);
    }

    let mut blob = Vec::new();
    blob.extend_from_slice(b"openssh-key-v1\0");
    write_bytes(&mut blob, b"none");
    write_bytes(&mut blob, b"none");
    write_bytes(&mut blob, b"");
    write_u32(&mut blob, 1);
    write_bytes(&mut blob, &pub_blob);
    write_bytes(&mut blob, &priv_section);

    openssh_private_key_wrap(blob)
}

/// Compute a^-1 mod m using the extended Euclidean algorithm.
/// Bridges rsa's `num-bigint-dig` BigUint to `num-bigint` BigInt via bytes.
fn mod_inverse(a: &rsa::BigUint, m: &rsa::BigUint) -> rsa::BigUint {
    use num_bigint::{BigInt, Sign};

    // Convert rsa::BigUint → bytes → num_bigint::BigInt
    let a_int = BigInt::from_bytes_be(Sign::Plus, &a.to_bytes_be());
    let m_int = BigInt::from_bytes_be(Sign::Plus, &m.to_bytes_be());

    let (_, x, _) = extended_gcd(a_int, m_int.clone());
    let result = ((x % m_int.clone()) + m_int.clone()) % m_int;

    // Convert result (num_bigint::BigUint) back to rsa::BigUint via bytes
    let (_, bytes) = result.to_bytes_be();
    rsa::BigUint::from_bytes_be(&bytes)
}

fn extended_gcd(
    a: num_bigint::BigInt,
    b: num_bigint::BigInt,
) -> (num_bigint::BigInt, num_bigint::BigInt, num_bigint::BigInt) {
    use num_bigint::BigInt;
    if a == BigInt::from(0i32) {
        (b, BigInt::from(0i32), BigInt::from(1i32))
    } else {
        let (g, x, y) = extended_gcd(b.clone() % a.clone(), a.clone());
        (g, y.clone() - (b / a.clone()) * x.clone(), x)
    }
}

// ── Progress reporter ─────────────────────────────────────────────────────────

fn progress_reporter(counter: Arc<AtomicU64>, found: Arc<AtomicBool>, start: Instant) {
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(2));
            if found.load(Ordering::Relaxed) {
                break;
            }
            let n = counter.load(Ordering::Relaxed);
            let elapsed = start.elapsed().as_secs_f64();
            let rate = if elapsed > 0.0 { n as f64 / elapsed } else { 0.0 };
            eprint!(
                "\r  Tried {:>9} keys  |  {:.0} keys/sec  |  {:.0}s elapsed   ",
                n, rate, elapsed
            );
            let _ = io::stderr().flush();
        }
        eprintln!();
    });
}

// ── CLI ───────────────────────────────────────────────────────────────────────

fn print_usage(prog: &str) {
    eprintln!(
        r#"
vanity-ssh — generate SSH keys whose public key contains a desired string

USAGE:
    {prog} [OPTIONS] <pattern>

OPTIONS:
    -t, --type <type>       Key type: rsa1024 | rsa2048 | ed25519  [default: ed25519]
    -i, --insensitive       Case-insensitive pattern matching
    -j, --threads <n>       Number of parallel threads  [default: logical CPUs]
    -c, --comment <text>    Comment field in public key  [default: vanity@ssh]
    -o, --output <stem>     Output file stem (writes <stem> and <stem>.pub)
    -y, --yes               Skip confirmation prompt
    -h, --help              Show this help

EXAMPLES:
    {prog} ACME                          # fast ED25519, case-sensitive
    {prog} -t rsa2048 -i mycompany       # RSA-2048, case-insensitive
    {prog} -t ed25519 CAFE -o ~/.ssh/id_vanity

NOTE:
    The pattern is searched in the base64-encoded public key blob.
    RSA-1024 is fast to generate but considered cryptographically weak;
    use RSA-2048 or ED25519 for any real-world key.
"#
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let prog = &args[0];

    if args.len() < 2 || args.iter().any(|a| a == "-h" || a == "--help") {
        print_usage(prog);
        std::process::exit(0);
    }

    // ── Defaults ──
    let mut key_type = KeyType::Ed25519;
    let mut case_sensitive = true;
    let mut num_threads = num_cpus();
    let mut comment = "vanity@ssh".to_string();
    let mut output_stem: Option<String> = None;
    let mut skip_confirm = false;
    let mut pattern: Option<String> = None;

    // ── Arg parse ──
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-t" | "--type" => {
                i += 1;
                key_type = match args.get(i).map(|s| s.as_str()) {
                    Some("rsa1024") => KeyType::Rsa1024,
                    Some("rsa2048") => KeyType::Rsa2048,
                    Some("ed25519") => KeyType::Ed25519,
                    other => {
                        eprintln!("Unknown key type: {:?}", other);
                        std::process::exit(1);
                    }
                };
            }
            "-i" | "--insensitive" => case_sensitive = false,
            "-j" | "--threads" => {
                i += 1;
                num_threads = args[i].parse().unwrap_or(num_threads);
            }
            "-c" | "--comment" => {
                i += 1;
                comment = args[i].clone();
            }
            "-o" | "--output" => {
                i += 1;
                output_stem = Some(args[i].clone());
            }
            "-y" | "--yes" => skip_confirm = true,
            s if !s.starts_with('-') => {
                if pattern.is_some() {
                    eprintln!("Multiple patterns supplied; only one is supported.");
                    std::process::exit(1);
                }
                pattern = Some(s.to_string());
            }
            other => {
                eprintln!("Unknown option: {}", other);
                print_usage(prog);
                std::process::exit(1);
            }
        }
        i += 1;
    }

    let pattern = match pattern {
        Some(p) => p,
        None => {
            eprintln!("Error: no pattern supplied.");
            print_usage(prog);
            std::process::exit(1);
        }
    };

    // ── Validate pattern ──
    let pat_len = pattern.len();
    if pat_len < 5 || pat_len > 20 {
        eprintln!("Pattern must be between 5 and 20 characters (got {}).", pat_len);
        std::process::exit(1);
    }

    // Validate base64 characters
    let b64_chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";
    let effective = if case_sensitive {
        pattern.clone()
    } else {
        // allow uppercase in input but search lowercased
        pattern.to_lowercase()
    };
    for ch in effective.chars() {
        if !b64_chars.contains(ch) {
            if !case_sensitive {
                // lower-case b64 includes a-z
            } else if !b64_chars.contains(ch) {
                eprintln!(
                    "Warning: character '{}' is not in the base64 alphabet; \
                     it will never appear in the key blob.",
                    ch
                );
            }
        }
    }

    // ── Benchmark then estimate ──
    eprint!("  Benchmarking {} key generation ({} thread(s))… ", key_type.name(), num_threads);
    let _ = io::stderr().flush();
    let measured_rate = benchmark_keygen(key_type, num_threads);
    eprintln!("{:.0} keys/sec", measured_rate);

    let (expected, msg) = estimate_feasibility(&pattern, key_type, num_threads, measured_rate);
    println!("\n╔══ Feasibility Estimate ═══════════════════════════════════╗");
    for line in msg.lines() {
        println!("║  {:<56}║", line);
    }
    println!("╚═══════════════════════════════════════════════════════════╝\n");

    if expected > 1e12 {
        let suggestion = match key_type {
            KeyType::Ed25519 => "Consider a shorter pattern.",
            _ => "Consider a shorter pattern or ED25519 key type.",
        };
        eprintln!("⚠  This pattern is extremely unlikely to be found in a reasonable timeframe.\n   {}", suggestion);
    }

    if !skip_confirm {
        print!("Proceed? [y/N] ");
        let _ = io::stdout().flush();
        let mut input = String::new();
        io::stdin().read_line(&mut input).unwrap();
        if !input.trim().eq_ignore_ascii_case("y") {
            println!("Aborted.");
            std::process::exit(0);
        }
    }

    println!(
        "\nSearching with {} thread(s) for pattern {:?} in {} public keys…\n",
        num_threads,
        pattern,
        key_type.name()
    );

    // Shared counter + found flag for the progress thread
    let counter_shared = Arc::new(AtomicU64::new(0));
    let found_shared = Arc::new(AtomicBool::new(false));
    let start = Instant::now();
    progress_reporter(
        Arc::clone(&counter_shared),
        Arc::clone(&found_shared),
        start,
    );

    // ── Run search ──
    // Note: the progress counter above is a display-only reporter; the actual
    // per-thread counters are internal to each search function. We thread a
    // shared counter through by re-implementing a thin wrapper here.
    let result = run_search(
        key_type,
        &pattern,
        case_sensitive,
        num_threads,
        &comment,
        Arc::clone(&counter_shared),
        Arc::clone(&found_shared),
    );

    let elapsed = start.elapsed();
    let total = counter_shared.load(Ordering::Relaxed);

    match result {
        Some((priv_pem, pub_line)) => {
            println!(
                "\n✔  Found after {} keys in {:.2}s ({:.0} keys/sec)\n",
                total,
                elapsed.as_secs_f64(),
                total as f64 / elapsed.as_secs_f64().max(0.001)
            );

            match &output_stem {
                Some(stem) => {
                    let priv_path = stem.clone();
                    let pub_path = format!("{}.pub", stem);
                    std::fs::write(&priv_path, &priv_pem).expect("Failed to write private key");
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        std::fs::set_permissions(
                            &priv_path,
                            std::fs::Permissions::from_mode(0o600),
                        )
                        .ok();
                    }
                    std::fs::write(&pub_path, format!("{}\n", pub_line))
                        .expect("Failed to write public key");
                    println!("  Private key → {}", priv_path);
                    println!("  Public key  → {}", pub_path);
                }
                None => {
                    println!("── Private key ─────────────────────────────────────────────");
                    println!("{}", priv_pem);
                    println!("── Public key ──────────────────────────────────────────────");
                    println!("{}", pub_line);
                }
            }
        }
        None => {
            eprintln!("Search failed unexpectedly.");
            std::process::exit(1);
        }
    }
}

// ── Unified search entry point ────────────────────────────────────────────────
// Wraps the key-type-specific search functions and updates the shared counters.

fn run_search(
    key_type: KeyType,
    pattern: &str,
    case_sensitive: bool,
    num_threads: usize,
    comment: &str,
    counter: Arc<AtomicU64>,
    found: Arc<AtomicBool>,
) -> Option<(String, String)> {
    let pat = if case_sensitive {
        pattern.to_string()
    } else {
        pattern.to_lowercase()
    };

    let result: Arc<std::sync::Mutex<Option<(String, String)>>> =
        Arc::new(std::sync::Mutex::new(None));

    let mut handles = vec![];

    for _ in 0..num_threads {
        let found = Arc::clone(&found);
        let counter = Arc::clone(&counter);
        let result = Arc::clone(&result);
        let pat = pat.clone();
        let comment = comment.to_string();
        let key_type = key_type;
        let case_sensitive = case_sensitive;

        let handle = std::thread::spawn(move || {
            let mut rng = rand::thread_rng();

            loop {
                if found.load(Ordering::Relaxed) {
                    break;
                }

                let (blob, priv_pem, key_type_str) = match key_type {
                    KeyType::Ed25519 => {
                        use ed25519_dalek::SigningKey;
                        let mut seed = [0u8; 32];
                        rng.fill_bytes(&mut seed);
                        let sk = SigningKey::from_bytes(&seed);
                        let pk = sk.verifying_key();
                        let pub_bytes: [u8; 32] = pk.to_bytes();
                        let blob = ed25519_pubkey_blob(&pub_bytes);
                        let pem = openssh_ed25519_private_key(&sk, &pub_bytes, &comment);
                        (blob, pem, "ssh-ed25519")
                    }
                    KeyType::Rsa1024 | KeyType::Rsa2048 => {
                        let bits = match key_type {
                            KeyType::Rsa1024 => 1024,
                            _ => 2048,
                        };
                        let priv_key = match RsaPrivateKey::new(&mut rng, bits) {
                            Ok(k) => k,
                            Err(_) => return,
                        };
                        let pub_key = rsa::RsaPublicKey::from(&priv_key);
                        let blob = rsa_pubkey_blob(&pub_key);
                        let pem = openssh_rsa_private_key(&priv_key, &comment);
                        (blob, pem, "ssh-rsa")
                    }
                };

                let b64 = B64.encode(&blob);
                let haystack = if case_sensitive {
                    b64.clone()
                } else {
                    b64.to_lowercase()
                };

                counter.fetch_add(1, Ordering::Relaxed);

                if haystack.contains(&pat) {
                    if !found.swap(true, Ordering::SeqCst) {
                        let pub_line = format_pubkey(key_type_str, &blob, &comment);
                        let mut lock = result.lock().unwrap();
                        *lock = Some((priv_pem, pub_line));
                    }
                    break;
                }
            }
        });
        handles.push(handle);
    }

    for h in handles {
        let _ = h.join();
    }

    Arc::try_unwrap(result).ok()?.into_inner().ok()?
}

/// Return the number of logical CPUs (fallback: 4).
fn num_cpus() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
}
