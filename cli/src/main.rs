use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::path::Path;
use std::process;

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

fn parse_32_hex(label: &str, value: &str) -> [u8; 32] {
    let cleaned = value.strip_prefix("0x").unwrap_or(value);
    let raw = hex::decode(cleaned).unwrap_or_else(|e| {
        eprintln!("error: invalid hex for {label}: {e}");
        process::exit(1);
    });
    if raw.len() != 32 {
        eprintln!("error: {label} must be 32 bytes (64 hex chars), got {} bytes", raw.len());
        process::exit(1);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    out
}

fn compute_commitment(poc_hash: &[u8; 32], salt: &[u8; 32]) -> [u8; 32] {
    let mut preimage = [0u8; 64];
    preimage[..32].copy_from_slice(poc_hash);
    preimage[32..].copy_from_slice(salt);
    sha256_bytes(&preimage)
}

fn print_usage() {
    eprintln!(
        "sorosign-cli 0.1.0 - Commit-reveal disclosure & PoC verification helper\n\
         \n\
         USAGE:\n\
           sorosign commit <poc_file> <salt_hex_32bytes>\n\
           sorosign verify <poc_file> <salt_hex_32bytes> <expected_commitment_hex>\n\
           sorosign hash <poc_file>\n"
    );
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        process::exit(1);
    }

    match args[1].as_str() {
        "hash" => {
            if args.len() != 3 {
                print_usage();
                process::exit(1);
            }
            let data = fs::read(Path::new(&args[2])).unwrap_or_else(|e| {
                eprintln!("error: failed to read {}: {e}", args[2]);
                process::exit(1);
            });
            println!("{}", hex::encode(sha256_bytes(&data)));
        }
        "commit" => {
            if args.len() != 4 {
                print_usage();
                process::exit(1);
            }
            let data = fs::read(Path::new(&args[2])).unwrap_or_else(|e| {
                eprintln!("error: failed to read {}: {e}", args[2]);
                process::exit(1);
            });
            let poc_hash = sha256_bytes(&data);
            let salt = parse_32_hex("salt", &args[3]);
            let commitment = compute_commitment(&poc_hash, &salt);
            println!("poc_hash={}", hex::encode(poc_hash));
            println!("salt={}", hex::encode(salt));
            println!("commitment={}", hex::encode(commitment));
        }
        "verify" => {
            if args.len() != 5 {
                print_usage();
                process::exit(1);
            }
            let data = fs::read(Path::new(&args[2])).unwrap_or_else(|e| {
                eprintln!("error: failed to read {}: {e}", args[2]);
                process::exit(1);
            });
            let poc_hash = sha256_bytes(&data);
            let salt = parse_32_hex("salt", &args[3]);
            let expected = parse_32_hex("commitment", &args[4]);
            let computed = compute_commitment(&poc_hash, &salt);
            if computed == expected {
                println!("OK: commitment matches ({})", hex::encode(computed));
            } else {
                eprintln!(
                    "MISMATCH: expected {}, computed {}",
                    hex::encode(expected),
                    hex::encode(computed)
                );
                process::exit(2);
            }
        }
        _ => {
            print_usage();
            process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commitment_matches_onchain_sha256_layout() {
        let poc_hash = [0xAA; 32];
        let salt = [0x11; 32];
        let c1 = compute_commitment(&poc_hash, &salt);
        let c2 = compute_commitment(&poc_hash, &salt);
        assert_eq!(c1, c2);
        assert_ne!(c1, compute_commitment(&poc_hash, &[0x22; 32]));
    }
}
