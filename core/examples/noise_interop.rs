//! Test croisé Noise : répondeur snow (dring-core) contre initiateur Go
//! (relais, backend/internal/noise). Le binaire est construit et piloté par
//! la CI (job core, avec backend/internal/noise/cross_test.go) ; sans lui,
//! le test Go est sauté.
//!
//! Protocole stdio : une ligne hexadécimale par message.
//!   1. <- message 1 (-> e)
//!   2. -> message 2 (<- e, ee, s, es)
//!   3. <- message 3 (-> s, se)
//!   4. <- chiffré transport ; clair attendu : "dring-cross-go"
//!   5. -> chiffré transport de "dring-cross-rust"
//! Sortie 0 si le test croisé passe.

use std::io::{BufRead, Write};

fn read_line() -> String {
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).expect("stdin");
    line.trim().to_string()
}

fn print_line(line: &str) {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{}", line).expect("stdout");
    out.flush().expect("flush");
}

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn main() {
    let role = std::env::args().nth(1).unwrap_or_default();
    if role != "responder" {
        eprintln!("usage : noise_interop responder");
        std::process::exit(2);
    }

    let params: snow::params::NoiseParams =
        "Noise_XX_25519_ChaChaPoly_SHA256".parse().expect("params");
    // snow exige la clé statique locale du répondeur (cf. noise_session.rs).
    let kp = snow::Builder::new(params.clone())
        .generate_keypair()
        .expect("keypair statique");
    let mut hs = snow::Builder::new(params)
        .local_private_key(&kp.private)
        .build_responder()
        .expect("handshake");
    eprintln!("snow h0={}", hex_encode(hs.get_handshake_hash()));
    let mut buf = vec![0u8; 65535];

    // Message 1 (-> e).
    let m1_line = read_line();
    eprintln!("snow m1={}", m1_line);
    let m1 = hex_decode(&m1_line);
    eprintln!("snow m1len={}", m1.len());
    hs.read_message(&m1, &mut buf).expect("message 1");
    eprintln!("snow h1={}", hex_encode(hs.get_handshake_hash()));
    // Message 2 (<- e, ee, s, es).
    let n2 = hs.write_message(b"", &mut buf).expect("message 2");
    eprintln!("snow m2={}", hex_encode(&buf[..n2]));
    print_line(&hex_encode(&buf[..n2]));
    // Message 3 (-> s, se).
    let m3 = hex_decode(&read_line());
    hs.read_message(&m3, &mut buf).expect("message 3");
    let mut transport = hs.into_transport_mode().expect("transport");

    // Aller : le relais Go chiffre, snow déchiffre.
    let ct = hex_decode(&read_line());
    let n = transport.read_message(&ct, &mut buf).expect("transport aller");
    assert_eq!(&buf[..n], &b"dring-cross-go"[..], "clair aller inattendu");
    // Retour : snow chiffre, le relais Go déchiffre.
    let n = transport
        .write_message(b"dring-cross-rust", &mut buf)
        .expect("transport retour");
    print_line(&hex_encode(&buf[..n]));
}
