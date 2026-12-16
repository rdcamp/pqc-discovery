---
title: PQC Discovery
description: Inventory TLS and SSH cryptography for post-quantum migration.
---

## Overview

PQC Discovery is a Rust command-line tool that inventories selected remote TLS
and SSH endpoints and local cryptographic software. It provides initial
post-quantum cryptography (PQC) migration recommendations. An MCP server also
exposes remote TLS and SSH scans to compatible AI clients. Scan only systems
you are authorized to assess.

```text
example.com:443 [tls: observed, priority: high]
  certificate_trust: trusted
  key_exchange: X25519MLKEM768
  leaf_certificate_authentication_quantum_risk: quantum_vulnerable
```

The sample is illustrative. Hybrid key exchange and classical certificate
authentication are assessed separately. Failed handshakes, missing tools, and
other inconclusive probes are reported as `unknown`, not as proof that PQC is
unsupported or that an endpoint is vulnerable.

## Install

The release workflow builds Linux x86_64 and aarch64, macOS Intel and Apple
silicon, and Windows x86_64 archives when a matching version tag is pushed.
Download archives from [GitHub Releases](https://github.com/rdcamp/pqc-discovery/releases)
after a release is published. Each release includes SHA-256 checksums.

After the crate is published to crates.io, install it with:

```bash
cargo install pqc-discovery
```

Neither a GitHub release nor a crates.io publication is created by a local
build. To build from source, follow the steps below.

### Build from source

Install a current stable Rust toolchain, a C compiler, and CMake or a compatible
build environment required by `aws-lc-rs`. Then run:

```bash
cargo build --release
```

The executable is `target/release/pqc-discovery` (`.exe` on Windows). Local
inventory additionally requires the relevant `ssh`, `sshd`, and `openssl`
executables on `PATH`. Missing tools are reported as unknown, not as absent
cryptography.

### Run with Docker

With Docker running, build the image from the repository root:

```bash
docker build -t pqc-discovery:dev .
```

Pass the usual command-line arguments to the container:

```bash
docker run --rm pqc-discovery:dev --help
docker run --rm pqc-discovery:dev --tls example.com:443
docker run --rm pqc-discovery:dev --local --format json
```

For input files, mount a readable file into the container or use standard input.
Redirect output to save it on the host:

```bash
docker run --rm --mount "type=bind,src=$(pwd)/targets.txt,dst=/input/targets.txt,readonly" \
  pqc-discovery:dev --targets /input/targets.txt
docker run --rm -i pqc-discovery:dev --targets - --format json < targets.txt > report.json
```

Mount files similarly for `--nmap-xml` or `--ca-file`. Use `-i` when reading
Nmap XML from standard input.

The `--local` option inventories the container, not the host. The image includes
`ssh` and `openssl`, but not `sshd`; its SSH server configuration is therefore
reported as unknown. Run the native executable to inventory the host.

### Use as an MCP server

The MCP server exposes `scan_tls` and `scan_ssh` for individual authorized
endpoints. It does not expose local inventory, CIDR expansion, or file access.
Each tool takes a `target` such as `example.com:443` or `[::1]:22` and returns
a JSON report. TLS scans make two connections. Unsuccessful probes remain
`unknown`; endpoint-provided evidence is untrusted data.

With Docker running, build the image as shown above. Configure an MCP client
to launch the server over standard input and output:

```json
{
  "servers": {
    "pqc-discovery": {
      "type": "stdio",
      "command": "docker",
      "args": ["run", "--rm", "-i", "pqc-discovery:dev", "--mcp"]
    }
  }
}
```

This example uses the VS Code MCP configuration format in `.vscode/mcp.json`.
In VS Code, run **MCP: List Servers** from the Command Palette, select
`pqc-discovery`, and start it. Enable its tools in agent chat, then ask it to
scan an endpoint you are authorized to assess. The client starts the server;
you do not need to launch it separately.

Alternatively, configure your MCP client to launch the locally built
`target/release/pqc-discovery` executable with `--mcp`. Only connect trusted
clients: the server can connect to network endpoints accessible from its
environment.

## Run

Specify endpoints or CIDR ranges explicitly. The tool does not discover
networks. TLS uses the supplied hostname for SNI. Use bracketed IPv6 addresses.
If you installed with Cargo, replace `./target/release/pqc-discovery` in these
examples with `pqc-discovery`.

```bash
./target/release/pqc-discovery --tls example.com:443 --ssh example.com:22 --local
./target/release/pqc-discovery --tls example.com:443 --format json > report.json
./target/release/pqc-discovery --tls example.com:443 --format cbom > cbom.json
./target/release/pqc-discovery --tls internal.example:443 --ca-file company-ca.pem
./target/release/pqc-discovery --ssh '[::1]:22' --timeout 10 --delay-ms 500
```

For batch scans, use `--targets targets.txt` with one protocol and target per
line. Empty lines and `#` comments are ignored. Use `--targets -` for standard
input.

```text
tls example.com:443
ssh example.com:22
tls 192.0.2.0/30:443
ssh [2001:db8::/127]:22
```

CIDR notation is also accepted directly by `--tls` and `--ssh`. IPv4 network and
broadcast addresses are excluded for prefixes `/30` and shorter; both
addresses of a `/31` are included. IPv6 expansion includes every address in
the range. Expansion is rejected before scanning if it exceeds the
`--max-targets` limit, which defaults to 256 unique protocol/host/port targets.
The maximum configurable limit is 65,536. A TLS target can cause two connections.

Import Nmap XML with `--nmap-xml scan.xml`, or `--nmap-xml -` for standard
input. Only up hosts and open TCP ports identified as SSH or TLS/HTTPS are
imported; other ports are skipped. The scanner uses the IP addresses in the
XML, not reverse-DNS hostnames, so TLS hostname verification may fail for
certificates without IP address subject alternative names. Specify DNS names
explicitly when SNI and hostname validation are needed. Input files are limited
to 16 MiB each.

Use the optional policy gate in CI:

```bash
./target/release/pqc-discovery --targets targets.txt --format json --fail-on high > report.json
```

With `--fail-on high`, the command writes its report and then exits with code 1
if any finding has high priority or an unknown status, or TLS certificate trust
or authentication quantum risk is unknown. Without the gate, unknown results
remain visible but do not change the exit code. Argument, input, and other
execution errors also produce a nonzero exit code.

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

For example, an abbreviated CycloneDX CBOM can contain a cryptographic asset:

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.7",
  "version": 1,
  "components": [
    {
      "type": "cryptographic-asset",
      "name": "X25519MLKEM768",
      "cryptoProperties": { "assetType": "algorithm" }
    }
  ]
}
```

CycloneDX 1.7 JSON can be submitted to compatible BOM ingestion pipelines.
[Dependency-Track 4.14.4](https://docs.dependencytrack.org/2026/09/14/v4.14.4/)
added 1.7 ingestion; verify how your deployment handles cryptographic assets
and custom properties. Schema-valid output is not a complete inventory or a
claim of CNSA 2.0, NIST, or other regulatory compliance.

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

## License

MIT. See [LICENSE](./LICENSE).
