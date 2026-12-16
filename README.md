---
title: PQC Discovery
description: Inventory TLS and SSH cryptography for post-quantum migration.
---

## Overview

PQC Discovery is a Rust command-line tool that inventories selected remote TLS
and SSH endpoints and local cryptographic software. It provides initial
post-quantum cryptography (PQC) migration recommendations. Scan only systems you
are authorized to assess.

## Build

Install a current stable Rust toolchain, a C compiler, and CMake or a compatible
build environment required by `aws-lc-rs`. Then run:

```bash
cargo build --release
```

The executable is `target/release/pqc-discovery` (`.exe` on Windows). Local
inventory additionally requires the relevant `ssh`, `sshd`, and `openssl`
executables on `PATH`. Missing tools are reported as unknown, not as absent
cryptography.

## Run

Specify every endpoint explicitly. The tool does not discover networks or expand
IP ranges. TLS uses the supplied hostname for SNI. Use bracketed IPv6 addresses.

```bash
./target/release/pqc-discovery --tls example.com:443 --ssh example.com:22 --local
./target/release/pqc-discovery --tls example.com:443 --format json > report.json
./target/release/pqc-discovery --tls example.com:443 --format cbom > cbom.json
./target/release/pqc-discovery --tls internal.example:443 --ca-file company-ca.pem
./target/release/pqc-discovery --ssh '[::1]:22' --timeout 10 --delay-ms 500
```

The default timeout is five seconds per operation. Remote connections are
sequential, with a default 250 ms delay between connection attempts. Each TLS
endpoint receives a normal handshake and a separate X25519MLKEM768-only
handshake. SSH receives an identification exchange and key-exchange proposal;
the scanner does not log in.

Use `--format cbom` to export a CycloneDX 1.7 JSON CBOM. It contains observed
TLS and SSH protocols, available algorithm and TLS leaf-certificate metadata,
and locally detected executable versions. SSH algorithms are advertisements,
not proven negotiations. The CBOM preserves scan findings, errors, and limitations
in `pqc-discovery` properties; separate probes may produce separate components
for the same endpoint.

This is a partial, point-in-time inventory, not evidence that undiscovered assets
are absent. The scanner does not inventory private keys, secrets, tokens,
code-signing or device certificates, IPsec, or libraries used by applications.
It does not include private key material in the CBOM.

Run `./target/release/pqc-discovery --help` for all options. On Linux and Windows, copy the binary
to the host and use `--local` to inspect that machine. Local inventory reads the
tool versions and the cryptographic fields from `sshd -T`; it does not collect
private keys. Effective settings can differ due to service arguments, SSH Match
rules, permissions, and multiple installations. Local inventory is not a full
application, certificate-store, or operating-system crypto inventory.

## Interpret results

TLS findings include the negotiated protocol, cipher suite, key-exchange group,
and leaf-certificate public-key and signature algorithms and OIDs. The hybrid probe
demonstrates support only when it succeeds. SSH findings list the server's
advertised algorithms, not a completed negotiation or the actual host key.
Recognized SSH hybrid names include ML-KEM and the OpenSSH sntrup hybrid.

TLS findings separately report quantum risk for the leaf certificate's public
key and its issuer's signature. `quantum_vulnerable` means a recognized
classical algorithm could be broken by a sufficiently capable quantum
computer, enabling impersonation. This is separate from the negotiated
key-exchange group. Unknown algorithms are reported as `unknown`; no observed
leaf algorithm can establish that the full site or certificate chain is
quantum-safe.

TLS findings include `certificate_trust` and `certificate_trust_detail`. The
scanner checks the chain, certificate validity period, server-authentication
usage, and the supplied hostname or IP address against the scanner machine's
system trust anchors. Supply `--ca-file` to replace the system anchors with
certificates in a PEM file, such as a private CA. Verification uses Rustls
WebPKI rather than the operating system's certificate validation engine; OS
policies, revocation checking, and certificate transparency are not evaluated.

An untrusted or unknown certificate does not stop inventory collection, so its
findings may come from an impersonator. The scanner verifies the handshake
signature against the presented certificate, but does not authenticate SSH
host keys. Do not use it to transmit sensitive data.

An error, timeout, unsupported client algorithm, or failed handshake means
**unknown**, not that the server lacks PQC support. A successful hybrid
key exchange does not imply post-quantum certificate or host-key signatures.
The scanner tests one hybrid TLS group and a limited set of client algorithms,
so successful results do not enumerate all supported configurations. Assess
data sensitivity and retention, vendor support, and client compatibility before
prioritizing upgrades.

The `high` priority marks an untrusted or quantum-vulnerable TLS certificate,
observed classical key exchange, or an SSH proposal without a recognized hybrid
algorithm for early review. `review` marks hybrid observations and local SSH settings that still need authentication and
compatibility assessment. `informational` marks local software inventory, and
`unknown` marks inconclusive probes. These are preliminary heuristics, not
business-risk ratings.

See [NIST PQC standards](https://csrc.nist.gov/projects/post-quantum-cryptography)
and [TLS hybrid key agreement](https://datatracker.ietf.org/doc/html/rfc10024).
