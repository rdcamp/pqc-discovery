# Rattle port — work in progress

## Current experimental TLS-only path

`pqc.rt` now runs ordinary and hybrid-only TLS observations for TLS-only targets via `tls_resolved_flow.rt` and `tls_observe_mac.rt`. It does not combine TLS with local inventory or SSH. Explicit `--ca-file` takes precedence over environment/native roots. Selection errors are retained as unknown trust with detail; verification failures are reported as untrusted. Probe errors produce unknown findings. The handshake continues verification errors for inventory: it must never authenticate peers. It is not production-ready. This macOS path hard-codes `/opt/homebrew/opt/openssl/lib/libssl.4.dylib`; CA-path handling and limits differ from Rust. CBOM integration was not checked in this smoke test. MCP remains unavailable.

Build with `rattle-mac build rattle-port/pqc.rt -o /tmp/pqc-tls-experimental`. A local synthetic X25519MLKEM768 server was exercised through the CLI with matching and unrelated CA files: both TLS and hybrid findings were observed, respectively trusted and untrusted. A symlink-containing CA path produced unknown trust. These narrow checks do not establish broad parity, ABI/ownership, timeout, or trust-policy safety. No external endpoint was tested.

The development notes below include historical isolated-stage descriptions; this current status supersedes older statements that TLS is not wired into the CLI.


These files are prototypes, not a replacement for the PQC Discovery CLI. The Rust sources remain unchanged.

- `pqc.rt` supports experimental macOS local inventory, SSH discovery, or a combination of the two and text, JSON, or CBOM output. Nmap XML SSH-only import is experimental. TLS-only observation is experimental; TLS-mixed modes and MCP remain unavailable; SSH-only discovery is experimental. It is not a replacement CLI.
- `report.rt` models findings, gate behavior, text rendering and JSON rendering. Its main function runs small local checks, including JSON examples.
- `endpoint.rt` prototypes endpoint parsing and labeling with local checks.
- `target_set.rt` handles direct endpoint deduplication, target limits, and target-text lines with comments. It expands IPv4 and bracketed IPv6 CIDRs with a target cap; Nmap XML and real discovery are not implemented there.
- `target_collect.rt` connects parsed direct targets to bounded target-file or stdin text; Nmap XML is rejected. Its tests use local fixtures only.
- `gate_test.rt` and `json_quote_test.rt` are isolated smoke tests.
- `cli_args_test.rt` parses a subset: `--local`, `--format`, `--fail-on`, numeric limits, repeated `--tls`/`--ssh`, and repeated target and XML path options, separate or equals values, and scalar duplicate checks. It does not execute discovery or fully reproduce Clap (help, version, error text and edge cases); MCP remains unsupported.
- `integration_test.rt` combines the parser and report model with synthetic fixtures; it runs no discovery.

From the repository root, run:

```sh
rattle-mac run rattle-port/report.rt
rattle-mac run rattle-port/endpoint.rt
rattle-mac run rattle-port/target_set_test.rt
rattle-mac run rattle-port/cidr_test.rt
rattle-mac run rattle-port/input_test.rt
rattle-mac run rattle-port/target_collect_test.rt
rattle-mac run rattle-port/gate_test.rt
rattle-mac run rattle-port/json_quote_test.rt
rattle-mac run rattle-port/cli_args_test.rt
rattle-mac run rattle-port/integration_test.rt
rattle-mac run rattle-port/ssh_kex.rt
rattle-mac run rattle-port/ssh_finding_test.rt
rattle-mac run rattle-port/ssh_packet_test.rt
rattle-mac run rattle-port/inventory_test.rt
rattle-mac run rattle-port/net_support_test.rt
```
`ssh_kex.rt` parses KEXINIT payloads and classifies hybrid names. `ssh_finding_test.rt` maps synthetic observations into findings and exercises the parser-to-report path. `ssh_packet_test.rt` builds and decodes packet frames with caller-supplied entropy, using deterministic local fixtures. `net_support_test.rt` checks loopback listener support. These are not a complete SSH probe: exchange, secure randomness, timeouts and integration remain.`

`inventory.rt` maps supplied OS, version and sshd configuration results to findings. `inventory_test.rt` checks synthetic success, empty and error cases, duplicate settings, and report rendering/gating. It does not execute or collect commands. A capability probe (`process_support_probe.txt`) failed to compile on rattle-mac 0.1.1: `std::process::Command` was not in scope. That probe ran no subprocess. Separately, `c_ffi_test.rt` called getpid and `spawn_support_test.rt` used C posix_spawn and waitpid for local /usr/bin/true, both returning 0 on this host. This is only a capability check: `spawn_pipe_test.rt` also captured one short stdout message from local `/bin/echo` and returned 0. This is only a capability check; see Experimental macOS process runner below for newer work and remaining gaps.



Remaining: integrate the prototypes and port the CLI, TLS and SSH probes, inventory, CBOM and MCP functionality. Add differential and local-fixture tests before treating this as behaviorally equivalent.

## Report differential fixture

`report_fixture.rt` and `rust-fixture/main.rs` construct the same synthetic report: an unknown finding and an observed high-priority finding with Unicode and escaped evidence. On this host, their JSON, text and gate outputs matched byte-for-byte. This is one fixture, not proof of full equivalence.

From the repository root (the cached binary path is specific to rattle-mac 0.1.1 on this host):

```sh
cargo run --offline --quiet --manifest-path rattle-port/rust-fixture/Cargo.toml --bin report-fixture > /tmp/pqc-rust-report.out
rattle-mac run rattle-port/report_fixture.rt > /tmp/pqc-rattle-build.out
~/.cache/rattle-mac/report_fixture > /tmp/pqc-rattle-report.out
diff -u /tmp/pqc-rust-report.out /tmp/pqc-rattle-report.out
```

Stop if either build fails; otherwise the cached binary or output may be stale.
Stdin fixture checks (synthetic local input only):

```sh
printf 'tls fixture.test:443\n' | rattle-mac run rattle-port/input_stdin_test.rt
printf 'tls fixture.test:443\n' | rattle-mac run rattle-port/target_collect_stdin_test.rt
```

## CBOM envelope prototype

`cbom.rt` renders a limited CycloneDX 1.7 envelope from a supplied report, serial number, and timestamp. It includes coverage, limitations, and compact finding properties. It maps observed local executable versions, SSH advertisements, and TLS findings including supplied certificate evidence. Serial and timestamp are caller-supplied and not validated or generated; the tool name/version are currently hard-coded. The generated wrapper uses this for local-only CBOM output; it is not a complete CBOM port.

`cbom_test.rt` checks compact finding escaping and rendering an observed TLS finding with a subject-only certificate. The Rust fixture uses the original CBOM module. Its serial number, timestamp, and fixture package name are normalized before comparison. One fixture with unknown TLS and two observed local-version findings compared equal as parsed JSON on this host; this is not comprehensive equivalence or schema validation.

From the repository root, after successful builds:

```sh
cargo run --offline --quiet --manifest-path rattle-port/rust-fixture/Cargo.toml --bin cbom-fixture > /tmp/pqc-rust-cbom.json
rattle-mac run rattle-port/cbom_test.rt > /tmp/pqc-cbom-build.out
~/.cache/rattle-mac/cbom_test > /tmp/pqc-cbom.json
python3 -c 'import json; assert json.load(open("/tmp/pqc-cbom.json")) == json.load(open("/tmp/pqc-rust-cbom.json"))'
```

Stop if either build or test fails; the cached binary and output may otherwise be stale.

SSH CBOM differential fixture: `cbom_ssh_fixture.rt` and `rust-fixture/cbom_ssh_fixture.rs` construct synthetic observed and unknown SSH findings. They cover both ML-KEM names in key exchange, filtered extension markers, an empty filtered list, banner versions, and escaped names. Parsed JSON matched on this host after normalizing serial, timestamp, and tool name. This is a limited fixture rather than schema validation or proof of complete equivalence.

```sh
cargo run --offline --quiet --manifest-path rattle-port/rust-fixture/Cargo.toml --bin cbom-ssh-fixture > /tmp/pqc-rust-ssh.json
rattle-mac run rattle-port/cbom_ssh_fixture.rt > /tmp/pqc-ssh-build.out
~/.cache/rattle-mac/cbom_ssh_fixture > /tmp/pqc-rattle-ssh.json
python3 -c 'import json; assert json.load(open("/tmp/pqc-rattle-ssh.json")) == json.load(open("/tmp/pqc-rust-ssh.json"))'
```
Stop if either build or run fails; a cached binary can be stale.

TLS differential fixture: `cbom_tls_fixture.rt` and `rust-fixture/cbom_tls_fixture.rs` cover three known TLS 1.3 suites, unknown and absent suites, a hybrid group, other group, and version variants. Parsed JSON matched on this host with the same normalization. It also covers synthetic certificate metadata, unrecognized algorithms with and without OIDs, and a subject-only certificate. It does not validate the schema.

```sh
cargo run --offline --quiet --manifest-path rattle-port/rust-fixture/Cargo.toml --bin cbom-tls-fixture > /tmp/pqc-rust-tls.json
rattle-mac run rattle-port/cbom_tls_fixture.rt > /tmp/pqc-tls-build.out
~/.cache/rattle-mac/cbom_tls_fixture > /tmp/pqc-rattle-tls.json
python3 -c 'import json; assert json.load(open("/tmp/pqc-rattle-tls.json")) == json.load(open("/tmp/pqc-rust-tls.json"))'
```
Stop if either build or run fails; a cached binary can be stale.

`spawn_timeout_test.rt` is another macOS-only capability check. It spawned a local two-second `/bin/sleep`, checked it with nonblocking `waitpid`, sent SIGKILL and reaped it; it returned 0 on this host. It does not implement a timeout runner or test error races, descendants, interrupted waits, output, or resource cleanup in all paths.

## Experimental macOS process runner

`process_mac.rt` uses macOS process APIs with pipes, readiness polling, a deadline, and direct-child termination/reaping. It is wired into the experimental local-only CLI; only fixture runs have been tested here. Output is capped at 1 MiB per stream and error text/status formatting differs from the Rust runner. It does not guarantee descendant cleanup; races, interrupted calls, resource failures, PATH behavior, and portability need more testing.

`process_mac_test.rt` exercises local echo, stdout/stderr selection, null stdin, a nonzero exit, missing executable, NUL input, a direct-child timeout, and an output-limit case. `inventory_process_test.rt` feeds synthetic local command output into inventory mapping and exercises larger simultaneous stdout/stderr. Neither test invokes live inventory or an external endpoint. These limited checks do not establish equivalence or production readiness.

```sh
rattle-mac run rattle-port/process_mac_test.rt
rattle-mac run rattle-port/inventory_process_test.rt
```

### Experimental inventory collection wiring

`inventory_collect_mac.rt` connects operating-system labels and the experimental process runner to the inventory mapping, in the original finding order with `ssh -V`, `openssl version`, and `sshd -T` arguments. The caller supplies platform labels and program paths. It is not used by the CLI or for live collection. The runner's resource, timeout, descendant-cleanup, status and portability limitations still apply. Do not treat this as an equivalent production collector.

`inventory_collect_test.rt` runs only `fixtures/inventory_stub.sh` and a nonexistent program. It checks ordering, version/config evidence and unknown results for missing executables. `inventory_fixture.rt` and `rust-fixture/inventory_fixture.rs` compare one successful synthetic collection on this macOS arm64 host. The Rattle fixture calls the stub by path; the Rust fixture restricts its own PATH to fixture symlinks. No live inventory was performed. This comparison does not test all errors, timeouts or environments.

From the repository root:
```sh
rattle-mac run rattle-port/inventory_collect_test.rt
rattle-mac build rattle-port/inventory_fixture.rt -o /tmp/pqc-rattle-inventory-fixture
cargo build --offline --manifest-path rattle-port/rust-fixture/Cargo.toml --bin inventory-fixture
/tmp/pqc-rattle-inventory-fixture > /tmp/pqc-rattle-inventory.json
rattle-port/rust-fixture/target/debug/inventory-fixture > /tmp/pqc-rust-inventory.json
python3 -c 'import json; a=json.load(open("/tmp/pqc-rattle-inventory.json")); b=json.load(open("/tmp/pqc-rust-inventory.json")); assert a["findings"][1]["evidence"]["version"]=="fixture ssh"; assert a==b'
```

### Experimental CBOM metadata

`cbom_metadata.rt` formats UUIDv4 URNs from 16 supplied bytes and UTC RFC 3339 timestamps from Unix seconds/nanoseconds, rejecting years outside 0000–9999 and invalid nanoseconds. `cbom_metadata_mac.rt` obtains 16 bytes from macOS `getentropy` and the realtime clock from `clock_gettime`, returning errors on failure. `cbom_generate_mac.rt` passes generated values to the existing subset renderer. This adapter is macOS-specific and is used in the experimental local, SSH, and combined CLI paths; the raw renderer still accepts unvalidated caller values. Renderer gaps, hard-coded tool identity and lack of schema validation remain.

`cbom_metadata_test.rt` tests fixed UUID values and samples generated serial shapes; it does not establish entropy quality or exercise system-call failure. `cbom_clock_test.rt` tests bounds and a realtime sample. Rattle and Rust fixtures matched across 256 deterministic UUID inputs and 1,010 timestamp inputs, including range edges and fractional seconds. `cbom_generate_test.rt` rendered an empty synthetic report; its serial and timestamp were independently parsed and checked. These are limited tests, not proof of equivalence or production readiness.

```sh
rattle-mac run rattle-port/cbom_metadata_test.rt
rattle-mac run rattle-port/cbom_clock_test.rt
rattle-mac run rattle-port/cbom_generate_test.rt
rattle-mac build rattle-port/cbom_uuid_fixture.rt -o /tmp/pqc-rattle-uuid
cargo build --offline --manifest-path rattle-port/rust-fixture/Cargo.toml --bin cbom-uuid-fixture
/tmp/pqc-rattle-uuid > /tmp/pqc-rattle-uuid.txt
rattle-port/rust-fixture/target/debug/cbom-uuid-fixture > /tmp/pqc-rust-uuid.txt
cmp /tmp/pqc-rattle-uuid.txt /tmp/pqc-rust-uuid.txt
rattle-mac build rattle-port/cbom_time_fixture.rt -o /tmp/pqc-rattle-time
cargo build --offline --manifest-path rattle-port/rust-fixture/Cargo.toml --bin cbom-time-fixture
/tmp/pqc-rattle-time > /tmp/pqc-rattle-time.txt
rattle-port/rust-fixture/target/debug/cbom-time-fixture > /tmp/pqc-rust-time.txt
cmp /tmp/pqc-rattle-time.txt /tmp/pqc-rust-time.txt
```

A separate calendar differential samples midnight for all 146,097 days of a 400-year Gregorian cycle and matched Rust on this host:
```sh
rattle-mac build rattle-port/cbom_calendar_fixture.rt -o /tmp/pqc-rattle-calendar
cargo build --offline --manifest-path rattle-port/rust-fixture/Cargo.toml --bin cbom-calendar-fixture
/tmp/pqc-rattle-calendar > /tmp/pqc-rattle-calendar.txt
rattle-port/rust-fixture/target/debug/cbom-calendar-fixture > /tmp/pqc-rust-calendar.txt
cmp /tmp/pqc-rattle-calendar.txt /tmp/pqc-rust-calendar.txt
```

JSON string quoting and text report evidence were compared byte-for-byte with Rust/serde_json over all ASCII scalar values plus eight selected Unicode scalars:
```sh
rattle-mac build rattle-port/json_diff_fixture.rt -o /tmp/pqc-rattle-json
cargo build --offline --manifest-path rattle-port/rust-fixture/Cargo.toml --bin json-diff-fixture
/tmp/pqc-rattle-json > /tmp/pqc-rattle-json.txt
rattle-port/rust-fixture/target/debug/json-diff-fixture > /tmp/pqc-rust-json.txt
cmp /tmp/pqc-rattle-json.txt /tmp/pqc-rust-json.txt
rattle-mac build rattle-port/report_text_diff.rt -o /tmp/pqc-rattle-text
cargo build --offline --manifest-path rattle-port/rust-fixture/Cargo.toml --bin report-text-diff
/tmp/pqc-rattle-text > /tmp/pqc-rattle-text.txt
rattle-port/rust-fixture/target/debug/report-text-diff > /tmp/pqc-rust-text.txt
cmp /tmp/pqc-rattle-text.txt /tmp/pqc-rust-text.txt
```

Standalone `--help` and `--version` remain incomplete and unversioned. They are not Clap-equivalent and do not work as mixed arguments. Nmap XML SSH-only import is experimental. TLS-only observation is experimental; TLS-mixed modes and MCP remain unavailable; SSH-only discovery is experimental.

### Additional runner checks
`process_exit_test.rt` checks exit statuses 7 and 255 and stderr formatting. `process_path_test.rt` checks one named synthetic executable via `posix_spawnp` and one missing name with PATH restricted to the fixture directory. This is not comprehensive PATH, status, signal, timeout, or resource-error coverage.
```sh
rattle-mac run rattle-port/process_exit_test.rt
rattle-mac build rattle-port/process_path_test.rt -o /tmp/pqc-process-path-test
PATH="$PWD/rattle-port/fixtures/bin" /tmp/pqc-process-path-test
```
A failure-mode inventory differential uses the same stub exiting 7 with stderr. On this host the parsed reports match after normalizing the Rattle fixture's literal stub path to the corresponding Rust command name (ssh, openssl, or sshd). The raw reports differ in that prefix; the fixture paths are deliberately different. This tests only one failure case.
```sh
PQC_FIXTURE_MODE=fail /tmp/pqc-rattle-inventory-fixture > /tmp/pqc-rattle-inventory-fail.json
PQC_FIXTURE_MODE=fail rattle-port/rust-fixture/target/debug/inventory-fixture > /tmp/pqc-rust-inventory-fail.json
python3 -c 'import json; a=json.load(open("/tmp/pqc-rattle-inventory-fail.json")); b=json.load(open("/tmp/pqc-rust-inventory-fail.json")); names={"ssh_version":"ssh","openssl_version":"openssl","sshd_configuration":"sshd"}; [f["evidence"].update(error=f["evidence"]["error"].replace("rattle-port/fixtures/inventory_stub.sh",names[f["probe"]],1)) for f in a["findings"] if f["probe"] in names]; assert a==b'
```

### Experimental XML reader only
`xml_ffi_probe.rt` loads macOS libxml2 and calls its initializer. `xml_reader_probe.rt` reads a single fixed synthetic document and attribute. `xml_events_mac.rt` is a bounded event-reader experiment; it is not an Nmap importer or wired into the CLI. It forces UTF-8, uses libxml2 NONET without DTD-loading/entity-substitution options, rejects NUL and non-simple doctypes/entity declarations by conservative byte preflight, and caps bytes, events, attributes and value lengths. These restrictions differ from the Rust parser and can reject otherwise valid documents. The approach and FFI have not been security audited or exhaustively tested for encodings, resource failures, malformed input, cleanup, or equivalence. Do not use it for untrusted input as a finished parser.
`xml_events_test.rt` checks a small synthetic event/attribute case, malformed XML, NUL, and two rejected declaration cases on this host. It does not establish absence of external I/O in all cases.
```sh
rattle-mac run rattle-port/xml_ffi_probe.rt
rattle-mac run rattle-port/xml_reader_probe.rt
rattle-mac run rattle-port/xml_events_test.rt
```

`nmap_model.rt` maps caller-supplied structured host/address/port observations into TargetSet; it has no XML parsing, file access, or network I/O. Its synthetic test covers filtering, IPv4/IPv6, deduplication, mismatch, missing address and cap behavior. One mapping fixture was compared with the original Rust `add_nmap` on corresponding synthetic XML; ordered endpoint lines matched. The Rust fixture uses an unused stub Endpoint parser, because the Nmap path constructs endpoints directly. This is not a comprehensive equivalence test.
```sh
rattle-mac run rattle-port/nmap_model_test.rt
cargo build --offline --manifest-path rattle-port/rust-fixture/Cargo.toml --bin nmap-fixture
rattle-mac build rattle-port/nmap_model_fixture.rt -o /tmp/pqc-nmap-model-fixture
/tmp/pqc-nmap-model-fixture > /tmp/pqc-nmap-rattle.txt
rattle-port/rust-fixture/target/debug/nmap-fixture > /tmp/pqc-nmap-rust.txt
cmp /tmp/pqc-nmap-rattle.txt /tmp/pqc-nmap-rust.txt
```

### Experimental macOS Nmap extraction
`nmap_xml_mac.rt` extracts the relevant host/status/address/port/service fields from `xml_events_mac.rt`, then `nmap_model.rt` maps them to targets. `target_collect_mac.rt` combines direct specs, target text and Nmap file/stdin inputs. These are experimental standalone modules, not called by `pqc.rt`; the existing `target_collect.rt` still rejects XML. The libxml2 FFI and declaration/encoding/resource restrictions are conservative but unaudited, and this is not a finished untrusted-input parser. Error behavior, accepted XML and full Rust equivalence remain unverified.

Local checks: `rattle-mac run rattle-port/nmap_xml_test.rt`, `rattle-mac run rattle-port/target_collect_mac_test.rt`, and `cat rattle-port/nmap_fixture.xml | rattle-mac run rattle-port/target_collect_mac_stdin_test.rt` returned 0. The tests cover one synthetic Nmap document, some malformed/missing fields, forbidden declarations, duplicate inputs, caps, missing file and synthetic stdin; they are not exhaustive.

The synthetic `nmap_fixture.xml` was extracted from `rust-fixture/nmap_fixture.rs`. From the repository root, build `rattle-mac run rattle-port/nmap_xml_fixture.rt`, then compare `~/.cache/rattle-mac/nmap_xml_fixture > /tmp/nmap-rattle.out` with `cargo run --offline --quiet --manifest-path rattle-port/rust-fixture/Cargo.toml --bin nmap-fixture > /tmp/nmap-rust.out` using `cmp /tmp/nmap-rattle.out /tmp/nmap-rust.out`. This one case matched byte for byte; it is not proof of equivalence.

### Experimental SSH I/O exchange
`ssh_packet.rt` is the packet codec extracted from `ssh_packet_test.rt`. `ssh_exchange_io.rt` performs identification and KEXINIT framing over caller-supplied reader/writer objects and caller-provided entropy. It does not create sockets, enforce a deadline, or authenticate; it is used by the experimental SSH-only CLI path. It is not a complete SSH probe. `rattle-mac run rattle-port/ssh_packet_test.rt` and `rattle-mac run rattle-port/ssh_exchange_io_test.rt` returned 0 locally. The latter used in-memory one-byte reads, a synthetic packet, and selected malformed identification/length/truncation cases; it is not live or comprehensive testing.

`ssh_deadline_io.rt` is a separate experimental wrapper around an already-connected TCP stream. It applies a remaining-time socket timeout before each read/write; it does not perform DNS or connect and does not cover those phases. Its error text and deadline semantics are not established as equivalent to Rust's outer timeout. It is used by the experimental SSH-only CLI path. `tcp_loopback_test.rt`, `ssh_deadline_io_test.rt`, and `ssh_deadline_slow_test.rt` returned 0 on this Mac using only 127.0.0.1:0: one echo, one synthetic SSH exchange, a silent peer and a slow byte stream. These checks do not prove correctness under all network/error conditions.

### TLS evidence-only helpers
`tls_finding.rt` maps caller-supplied evidence to an observed finding using the original scan's priority and recommendation rules. `tls_cert_classify.rt` ports the original OID name/risk and leaf-authentication classification tables. These helpers neither connect nor parse or verify certificates and are not wired into `pqc.rt`. They cannot substitute for the missing TLS backend or trust checks. Unknown probe errors still require the report model's unknown constructor.
Local checks: `rattle-mac run rattle-port/tls_finding_test.rt` and `rattle-mac run rattle-port/tls_cert_classify_test.rt`. The first covers selected evidence/trust/risk branches, including absent versus empty trust; the second covers all listed risk OIDs and selected names/fallbacks. These checks are not an end-to-end TLS test or proof of complete equivalence.

### Experimental local-only entry point
`local_flow.rt` connects the parser, macOS process runner, inventory mapper, report renderer, and CBOM generator. `pqc.rt` selects it only for `--local` without target or CA options. It otherwise fails without discovery. The runner resolves ssh, openssl and sshd via PATH. A live inventory has not been tested. Runner limitations above, parser differences, and incomplete CBOM/schema validation still apply.

`platform_mac.rt` calls macOS uname rather than using the Rattle shim constants, which reported linux/x86_64 on this ARM Mac. It accepts Darwin arm64 or x86_64 and maps to macos/aarch64 or macos/x86_64; unknown values fail. The uname ABI and only the ARM host path were tested; cross-architecture equivalence is not established.

A fixture-only check built `pqc.rt` with rattle-mac 0.1.1, restricted PATH to `rattle-port/fixtures/bin` and ran `--local --format json`. Parsed JSON matched the Rust inventory fixture on this macOS ARM host. The text and CBOM fixture runs exited 0, and the CBOM parsed as CycloneDX. Mixed `--local --tls 127.0.0.1:1` exited 2 without discovery. These are limited checks, not complete equivalence or production validation.

```sh
rattle-mac build rattle-port/pqc.rt -o /tmp/pqc-rt
PATH="$PWD/rattle-port/fixtures/bin" /tmp/pqc-rt --local --format json > /tmp/pqc-rt.json
rattle-mac run rattle-port/local_flow_test.rt
```

### TLS loopback capability fixtures (experimental)

`tls_loopback_probe.rt` is an explicitly **unverified**, loopback-only handshake capability probe. It must never be used to decide trust. `tls_verified_fixture.rt` separately exercises OpenSSL peer verification with one caller-supplied PEM trust anchor and DNS name, over 127.0.0.1 only. It dynamically loads the installed `/opt/homebrew/opt/openssl/lib/libssl.4.dylib`; this path and its FFI ABI are Mac-specific and not portable.

`sh rattle-port/tls_fixture_test.sh` builds the fixture server offline and the Rattle client, then tests a matching self-signed fixture anchor/name, a wrong name, and a different self-signed anchor. On this macOS arm64 host all three cases passed (the negative cases produced certificate alerts). The Rust fixture server clears nonblocking mode on the accepted socket. No external endpoints are contacted.

These checks are not a production backend and are not integrated into `pqc.rt`. They do not establish Rust parity or general trust correctness: default roots, chains, expiry, IP identities, policy settings, SNI behavior across servers, deadline/cleanup/error semantics, TLS/PQC evidence extraction and library/ABI portability still require implementation and testing. The unverified probe must not be reused as validation. The discovery CLI remains incomplete and fail-closed for target probes.

`tls_inventory_fixture.rt` tests a different, diagnostic-only callback that allows the fixture handshake to continue after certificate verification errors. It must **never** be used for peer authentication. The loopback suite now also checks that the matching case reports OpenSSL verify result 0, wrong host 62, and a different anchor 18, while all three fixture handshakes complete. This is only a callback/API capability check; it has not established signature-verification behavior, peer-certificate presence, multi-error handling, Rust error mapping, or safe handling of internal failures. It is not integrated into the CLI and is not a completed TLS inventory implementation.

Experimental SSH numeric observation: `ssh_scan_numeric.rt` connects the numeric-only SSH exchange to finding construction. It requires caller-supplied cookie and padding entropy, does not resolve hostnames, and is not integrated into `pqc.rt`. `rattle-mac run rattle-port/ssh_scan_numeric_test.rt` exercises a synthetic loopback KEXINIT, zero timeout, and hostname rejection. These checks do not establish general SSH, timing, error, or Rust-equivalence behavior; no external endpoint was probed.

The synthetic SSH report fixture matched parsed Rust JSON after replacing only the ephemeral target port. Both fixture servers advertise the same client KEXINIT algorithm lists; the Rust fixture uses system randomness and the Rattle fixture fixed entropy. This is one successful loopback case, not proof of parity.
```sh
cargo run --offline --quiet --manifest-path rattle-port/rust-fixture/Cargo.toml --bin ssh-scan-fixture > /tmp/ssh-rust.json
rattle-mac build rattle-port/ssh_scan_numeric_fixture.rt -o /tmp/ssh-rt-fixture
/tmp/ssh-rt-fixture > /tmp/ssh-rt.json
```

`ssh_scan_mac.rt` is an experimental macOS wrapper that calls `getentropy` for a 16-byte cookie and padding pool before a numeric SSH scan. `rattle-mac run rattle-port/ssh_scan_mac_test.rt` passed one synthetic loopback exchange on this host, including decoding the generated client packet. Entropy failure and quality are not tested; timing and error ordering differ from Rust because entropy is obtained before connecting and outside the scan deadline. It is not wired into the CLI.

`ssh_numeric_flow.rt` is an experimental, not-CLI-wired path joining the partial argument parser and target collection to numeric-only SSH observations, delay, report rendering and high gate. It rejects local inventory, CA, TLS, XML and hostnames rather than falling back to partial coverage. `rattle-mac run rattle-port/ssh_numeric_flow_test.rt` returned 0 for a synthetic loopback JSON/high-gate case and preflight hostname rejection. Text, CBOM, multiple-target ordering/delay and broader failure paths remain unverified. The CLI uses a separate experimental resolved SSH path; TLS and TLS-mixed modes remain unsupported.

### Experimental name resolution and SSH connector

`resolver.rt` runs `ToSocketAddrs` in a detached worker and polls for a result against a shared deadline. One mutable Resolver permits at most one outstanding lookup; after timeout the worker is not cancelled, and subsequent hostname lookups on that instance fail busy until it returns. This is not a global resource cap: creating many Resolver instances can leave many workers behind. Thread-spawn failures, worker panics, stalled system resolution, allocation bounds, synchronization edge cases, error parity and platform behavior are not comprehensively tested. Do not treat it as production-ready.

Hosts parsed as IPv4 or unscoped IPv6 literals bypass the worker, including while a hostname lookup is busy; the shared deadline is still checked. `resolver_test.rt` exercises loopback literals during a synthetic slow lookup and zero timeout. The numeric SSH CLI fixture also passed against a synthetic loopback peer. Scoped addresses and broad platform parity remain unverified.

`resolver_test.rt` checks a synthetic slow lookup timeout/busy/recovery, an injected error, 100 sequential synthetic successes, zero timeout, and localhost loopback lookup. `dns_support_test.rt`, `mutex_support_test.rt`, and `thread_detach_test.rt` are limited capability checks. `channel_timeout_probe.txt` records an unsuccessful mpsc capability attempt; it is not a buildable test.

`ssh_resolved_io.rt` combines numeric or resolved addresses, sequential timed connect, and the existing deadline exchange. Entropy is supplied by the caller; no authentication is performed. It is used by the experimental SSH-only CLI path, not the numeric CLI flow. `ssh_resolved_io_test.rt` passed for localhost and numeric loopback synthetic exchanges, zero timeout, and a silent loopback peer. DNS cancellation, multiple-address fallback, error/timeout equivalence, concurrency, and broader protocol cases remain unverified. No external endpoint was probed.

`ssh_numeric_flow_formats_test.rt` checks nonempty text, JSON and CBOM outputs and high-gate behavior for limited synthetic loopback cases; it is not broad format or behavior equivalence.

### TLS metadata loopback experiment

`tls_metadata_fixture.rt` is a diagnostic-only OpenSSL client that continues after verification errors; it must not be used to authenticate peers. `sh rattle-port/tls_metadata_test.sh` passed on this host and compared one loopback TLS 1.3 version, cipher and group against the synthetic Rust server, after normalizing naming differences. The client uses a hard-coded OpenSSL 4 path and unchecked operations in this experiment. Other versions and groups, FFI error handling and cleanup, certificate evidence, verification semantics, default roots and timeout behavior remain unverified. It is not integrated into the CLI and is not a production TLS backend.

`ssh_scan_resolved.rt` maps the experimental resolved SSH exchange to a finding, with caller-supplied entropy. `rattle-mac run rattle-port/ssh_scan_resolved_test.rt` passed for a synthetic localhost peer, zero timeout and refused loopback port. `ssh_resolved_io_test.rt` also passed a deterministic fallback from loopback port 0 to the fixture listener. These are limited tests, not proof of general behavior or error parity. The resolver worker cannot be cancelled, and this scan path is used by the experimental SSH-only CLI.

`tls_cert_oid_mac.rt` is an unsafe, diagnostic OpenSSL 4 helper for a live peer certificate. `sh rattle-port/tls_oid_test.sh` passed on this host: its loopback client OIDs matched the Rust fixture using x509-parser, and negotiated version/cipher/group matched after naming normalization. This is one generated certificate and handshake only; other algorithms, malformed certificates, library ABI/error paths, ownership and cleanup are not comprehensively validated. The client continues despite verification errors and must not authenticate peers. It is not wired into the CLI or a production TLS backend.

### Experimental SSH-only entry point

`pqc.rt` now routes SSH-only targets to `ssh_resolved_flow.rt` and emits an experimental warning on stderr. The flow uses one resolver per invocation and macOS entropy; TLS, CA options and TLS-mixed requests remain unsupported; XML SSH-only input is experimental. This is not a replacement CLI or production-validated scan. Detached DNS work is not cancelled after timeout; later lookups can fail busy, and deadline, entropy/error ordering, platform, protocol and multi-target parity remain unverified.

Local-only checks: `rattle-mac run rattle-port/ssh_resolved_flow_test.rt` and `rattle-mac run rattle-port/ssh_resolved_flow_formats_test.rt` returned 0 on synthetic localhost fixtures. Build `rattle-mac build rattle-port/pqc.rt -o /tmp/pqc-rt`, then run `cargo run --offline --quiet --manifest-path rattle-port/rust-fixture/Cargo.toml --bin ssh-cli-fixture`; this launches the entry point against a synthetic 127.0.0.1 listener using localhost. Its JSON matched `ssh-scan-fixture` after normalizing the target host and ephemeral port. This covers one successful report, not general equivalence. At that earlier stage mixed SSH/TLS and local/SSH inputs exited 2; the latter is now supported experimentally as described below; synthetic local inventory still returned four findings. No external endpoints were probed.

### Experimental combined SSH and local inventory

`ssh_local_flow.rt` appends local inventory findings after SSH findings and renders a single report, using the same experimental SSH and process-runner modules. `pqc.rt` routes SSH plus `--local` through it with an experimental warning. TLS, CA options and MCP remain unsupported at the entry point; XML SSH-only input is experimental. The resolver, entropy, runner, parser and renderer caveats above still apply; this is not a production-ready or complete port.

Local-only checks: `rattle-mac run rattle-port/ssh_local_flow_test.rt` returned 0 against a synthetic loopback SSH peer and the inventory stub. Build `pqc.rt` to `/tmp/pqc-rt`, then run `cargo run --offline --quiet --manifest-path rattle-port/rust-fixture/Cargo.toml --bin ssh-local-cli-fixture -- localhost json`; this fixture restricts PATH to `rattle-port/fixtures/bin` and listens only on 127.0.0.1. Its JSON matched the concatenated findings from the existing Rust SSH and inventory fixtures after normalizing only the loopback target label. The same fixture returned 0 for `text` and `cbom`; the CBOM parsed as CycloneDX with 12 components, but was not schema-validated or differentially compared in this combined case. A mixed SSH/TLS/local invocation returned 2 with empty stdout. These are narrow synthetic checks, not general equivalence. No live inventory or external endpoint was probed.

### TLS validity diagnostic

`tls_cert_time_mac.rt` is an unsafe OpenSSL peer-certificate validity experiment; the loopback fixture continues despite verification errors and must never authenticate peers. `sh rattle-port/tls_time_test.sh` matched the Rust x509-parser display and RFC3339 output for one default and 15 selected synthetic notAfter dates around calendar and UTCTime/GeneralizedTime boundaries. This is narrow coverage, not malformed-input, ABI, ownership, cleanup or general parity validation. It is not integrated into the CLI or a production TLS backend.
### TLS name diagnostic

`tls_cert_name_mac.rt` extracts a limited subject and issuer display from the peer certificate through OpenSSL 4. It rejects unsupported OIDs and value encodings rather than guessing; it is not a complete x509-parser replacement. The loopback-only `tls_name_test.sh` compares default, multi-attribute, empty, and chain fixtures against x509-parser and checks rejection of one unsupported OID.

This diagnostic continues handshakes despite verification errors and must never be used to authenticate peers. It is not integrated into the CLI or a production TLS backend. The FFI, cleanup, malformed-input handling, other name encodings and general parity remain unverified.

Reproduce from the project root: `sh rattle-port/tls_name_test.sh`.

### TLS peer-chain count diagnostic

`tls_cert_chain_mac.rt` obtains the client-side peer-sent chain length via OpenSSL 4, not the verified chain length. `tls_name_test.sh` checks the result against the synthetic server's one- and two-certificate chains. The helper has a 128-certificate diagnostic limit and has not been validated for ABI, pointer lifetime, cleanup, malformed inputs, or general parity. It is not integrated into the CLI.


### TLS handshake deadline diagnostic

`tls_deadline_mac.rt` experimentally drives an already-created OpenSSL 4 SSL object over an already-connected nonblocking socket using a caller-supplied start time and deadline. It does not create sockets, resolve names, validate trust, or cover earlier phases. The loopback fixture performs a diagnostic handshake and must not authenticate peers. It is not integrated into the CLI or a production TLS backend.

`sh rattle-port/tls_deadline_test.sh` returned 0 on this host for one successful local handshake, a silent peer and a slow-byte peer with a 150 ms deadline, and a zero deadline. These are narrow timing checks, not proof of deadline, error, ABI, pointer-lifetime, cleanup, interruption, trust, or cross-platform equivalence.

### TLS certificate evidence composition diagnostic

`tls_cert_evidence_mac.rt` combines the experimental OpenSSL peer-name, validity, OID and peer-sent chain diagnostics with the existing classification helper into a certificate evidence map. It requires live pointers supplied by its caller, fails when a constituent helper fails, and does not perform handshake, trust validation, or authentication. The loopback fixture continues despite verification errors and must never authenticate peers. This is not integrated into the CLI or a production backend.

`sh rattle-port/tls_cert_evidence_test.sh` returned 0 on this host. It checks the map against x509-parser outputs and server-sent chain count for default, multi-attribute, empty and two-certificate synthetic fixtures, checks one EC/SHA-384 classification, and rejects an unsupported name OID. This is narrow coverage, not comprehensive evidence parity, FFI/ABI, malformed-input, pointer-lifetime or security validation.

### TLS negotiated metadata diagnostic

`tls_negotiated_mac.rt` reads version, cipher and group from a caller-supplied live OpenSSL 4 SSL object, and recognizes selected TLS 1.3 ciphers and groups and one TLS 1.2 cipher; unsupported combinations fail closed. It does not perform a handshake or verify trust. The loopback-only `sh rattle-port/tls_negotiated_test.sh` returned 0 on this host, comparing one negotiated TLS 1.3 suite/group and the existing certificate evidence across synthetic default, multi-attribute, empty and chain fixtures, and rejecting an unsupported name OID. The fixture continues despite verification errors and must never authenticate peers. These narrow checks do not validate ABI, pointer lifetime, cleanup, malformed inputs, trust, or broad protocol parity. The helper is not integrated into the CLI or a production backend.

`sh rattle-port/tls_group_test.sh` compares the normalized client metadata with the local Rust server's negotiated metadata for X25519MLKEM768, X25519, secp256r1 and secp384r1 on this host. It caught OpenSSL's lowercase `x25519` spelling; the helper now maps it to Rust's `X25519` and recognizes the two elliptic-curve group names. The test returned 0 for those four TLS 1.3 handshakes with one cipher suite. `rattle-mac run rattle-port/tls_negotiated_test.rt` returned 0 for selected mappings and fail-closed unknowns. These are narrow checks, not authentication, broad negotiation parity, ABI safety, or CLI integration.

`sh rattle-port/tls12_test.sh` restricts the local Rust fixture to TLS 1.2 and compares metadata for X25519, secp256r1 and secp384r1 with ECDHE-ECDSA-AES256-GCM-SHA384. The helper maps that single observed suite to Rust's spelling and rejects unrecognized version/cipher combinations. On this host the fixture and selected unit checks returned 0. Other TLS 1.2 suites, authentication, malformed peers, general parity and production safety remain unverified; this is not wired into the CLI.

`sh rattle-port/tls12_cipher_test.sh` also returned 0 on this host for three TLS 1.2 ECDHE-ECDSA suites (AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305), each on X25519. The client normalized metadata matched the same-handshake Rust fixture metadata. The helper now maps these selected names and rejects them for TLS 1.3. This is narrow loopback coverage, not broad cipher, authentication, ABI, malformed-peer or production validation; it is not wired into the CLI.

The loopback-only `sh rattle-port/tls_fixture_test.sh` also passed on this host with a synthetic CA-signed leaf plus peer-sent root and with an expired self-signed certificate. The verifying fixture rejected the expired certificate; the inventory callback continued and reported error 10. With both expiry and a wrong hostname, the callback reported error 10, not a complete list of failures. These are narrow checks: trust/error parity, signature failure, IP identities, internal errors, revocation, ABI and cleanup remain unverified. The callback fixture must never be used to authenticate peers.

### TLS identity configuration diagnostic

`tls_identity_mac.rt` is an unsafe, experimental OpenSSL 4 setup helper. It sets DNS host verification and SNI for non-IP names, or IP verification without SNI for parsed IPv4/IPv6 literals. It takes caller-owned live pointers and is not a verifier or an integrated TLS backend. `sh rattle-port/tls_identity_test.sh` returned 0 on this host with loopback-only synthetic tests: matching DNS, IPv4 and IPv6 SANs accepted; wrong DNS/IP and DNS-only certificate for an IP rejected; server observed DNS SNI and no SNI for the tested IP literals. The IPv6 identity was tested over an IPv4 loopback socket, not an IPv6 transport. Hostname syntax, wildcard/CN policy and Rust verifier parity, default roots, pointer lifetime, ABI and error paths remain unverified. Do not use this diagnostic to authenticate peers or treat it as production-ready.

The identity helper now sets OpenSSL NO_PARTIAL_WILDCARDS and NEVER_CHECK_SUBJECT for DNS names. The expanded loopback test returned 0 on this host: a CN-only certificate and a partial-wildcard SAN were rejected; a full-label wildcard SAN matched one name. The separate `sh rattle-port/tls_identity_diff_test.sh` returned 0 on this host. It compares Rattle/OpenSSL and a Rustls client against the same synthetic certificate in each loopback case: matching and wrong DNS/IP names, missing IP SAN, CN-only, partial and full wildcard, and a deeper hostname. Both clients agreed on accept/reject and server-observed SNI in these cases; IPv6 identity used IPv4 transport. This is narrow coverage, not general hostname-policy or trust parity, ABI/cleanup validation, or production safety.

### TLS trust differential diagnostic

`sh rattle-port/tls_trust_diff_test.sh` returned 0 on this host using sequential loopback clients against the same synthetic certificate per case. The OpenSSL inventory callback continued and reported verify_error 0 for trusted self-signed and CA-signed fixtures, 62 for wrong host, 10 for expiration, and 18 for an untrusted self-signed certificate. A Rustls verifying client accepted the first two and returned InvalidCertificate for the others. With a wrong anchor of the same subject name Rustls reported BadSignature; with a differently named anchor it reported UnknownIssuer, while OpenSSL reported 18 in both cases.

This exposes a detail-parity gap: the single OpenSSL verify result cannot by itself reproduce those Rust error details. The Rust client aborts on verification failure while the OpenSSL inventory fixture continues; this is not an end-to-end comparison of the original inventory verifier, signature failure handling, multiple simultaneous errors, or trust stores. The callback is diagnostic only and must never authenticate a peer. TLS remains unintegrated in the CLI.

### Loopback handshake-signature diagnostic

`sh rattle-port/tls_signature_test.sh` compares the OpenSSL inventory callback experiment with the original Rust inventory scanner on synthetic loopback peers. The fixture changes one byte of the TLS handshake signature, not the certificate. On this host, valid signatures completed for both a trusted anchor and a different same-subject anchor; Rust reported trusted and untrusted respectively. With the altered signature, the OpenSSL diagnostic failed the handshake and Rust produced an unknown finding with BadSignature in both anchor cases.

This is a narrow check of one generated certificate/key and negotiated handshake, not a general signature, trust, error-mapping, ABI or safety proof. The OpenSSL callback intentionally continues past certificate verification errors for inventory and must not authenticate peers. It remains experimental and is not integrated into the CLI.

### Experimental bounded JSON parser
`json_parse.rt` is an isolated experiment toward MCP, not an MCP server and not wired into the entry point. It accepts an already-valid UTF-8 string, caps it at 1 MiB, 10,000 value nodes and nesting depth 64, decodes JSON escapes and surrogate pairs, and preserves numbers as source text and object pairs in order (including duplicate keys). It rejects non-finite parsed numbers. Callers must define duplicate-key, numeric-type and JSON-RPC validation semantics; the cap applies after input has been read, so it is not a bounded streaming transport. It is not a substitute for serde_json, a security audit or a claim of MCP parity.
On this host, `json_parse_test.rt` passed. The deterministic differential fixture compared 427 selected/generated/mutated inputs with serde_json and checked five parser limit cases. The fixture compares semantic output by decoding the rendered values, so it does not validate lexical equivalence, all numeric rounding, duplicate-field deserialization, truncation under streaming, memory exhaustion or arbitrary malformed inputs. Large integers and numbers retain their original spelling rather than serde_json's numeric representation. Further testing and protocol work are required before integration.
Reproduce from the project root:
```sh
rattle-mac run rattle-port/json_parse_test.rt
rattle-mac build rattle-port/json_parse_fixture.rt -o /tmp/json-parse-fixture
cargo build --offline --manifest-path rattle-port/rust-fixture/Cargo.toml --bin json-parse-oracle
python3 rattle-port/json_parse_diff_test.py /tmp/json-parse-fixture rattle-port/rust-fixture/target/debug/json-parse-oracle
```

### Experimental newline framing
`mcp_framing.rt` reads one UTF-8 newline-delimited frame at a time, caps the pre-delimiter bytes at 1 MiB, strips CR before LF, accepts a final unterminated frame at EOF and treats oversize or invalid UTF-8 as fatal to the stream. Use a buffered reader; this implementation asks for one byte per read. It has no read deadline, JSON-RPC dispatch, cancellation or MCP integration. Its size cap and fatal error policy are deliberate restrictions and have not been shown equivalent to rmcp's transport.
`mcp_framing_test.rt` passed basic in-memory framing, EOF, UTF-8 and limit checks. The pipe fixture passed fragmented multibyte input, CRLF, empty and EOF frames, coalesced messages, invalid UTF-8 and oversize rejection on this host. This is narrow coverage, not a concurrency, allocation-failure or protocol-security audit.
```sh
rattle-mac run rattle-port/mcp_framing_test.rt
rattle-mac build rattle-port/mcp_framing_fixture.rt -o /tmp/mcp-framing-fixture
python3 rattle-port/mcp_framing_pipe_test.py /tmp/mcp-framing-fixture
```

### Experimental request envelopes
`mcp_envelope.rt` parses a single request-like object using `json_parse.rt`: it requires version 2.0 and a string method, accepts absent ID for notifications, a string ID, or a normalized numeric ID, accepts object or null/absent params, rejects duplicate core members and response members, and ignores other top-level members. It does not validate method-specific parameters, classify responses, dispatch requests, manage initialization/cancellation, or implement MCP. Unknown/nested duplicate-member handling and error/stream behavior have not been established as rmcp-equivalent. The framing and JSON limits also remain deliberate restrictions.
A local reference probe (initialize, initialized notification and ping only) observed success for integer/string IDs and null params; null ID, an out-of-i64 ID, array params, duplicate ID, extra result and wrong version produced Invalid request. The reference accepted numeric ID `1.0` and returned ID `1`; the experiment now normalizes that spelling. This is not a general differential test. No tool calls or endpoints were exercised.
`mcp_envelope_test.rt` passed selected envelope cases. The separate pipe fixture passed coalesced valid/invalid/final-EOF messages, fatal invalid UTF-8 and a fragmented multibyte request. The fixture is not an MCP server, and these cases are not a protocol or security audit.
```sh
rattle-mac run rattle-port/mcp_envelope_test.rt
rattle-mac build rattle-port/mcp_envelope_fixture.rt -o /tmp/mcp-envelope-fixture
python3 rattle-port/mcp_envelope_pipe_test.py /tmp/mcp-envelope-fixture
python3 rattle-port/mcp_reference_envelope_probe.py target/debug/pqc-discovery
```

Additional reference-only numeric probes returned i64 min/max integer IDs unchanged, normalized `1e0`, `1e3` and `-0.0` to integer IDs, and rejected `1.5`, `0.1`, `9007199254740993.0` and floating spellings of the i64 extremes. The experiment now accepts some float spellings whose parsed value is integral and within the exact float range. Its bounded significand conversion approximates this reference build; overflowed significands and extreme exponents fall back to native parsing, so parity is not guaranteed.

`mcp_reference_state_probe.py` records a few local control exchanges without tool calls. On this host, ping succeeded even before initialize and after initialize without the notification; tools/list before initialize and an empty initialize returned -32602. A repeated initialize returned another initialize result; an unknown method after initialize returned -32601. The notification produced no observed response within 0.2 s. A requested unsupported protocol version selected 2025-11-25. These are observations, not a complete state-machine specification; timing, concurrency and version negotiation remain untested. Run `python3 rattle-port/mcp_reference_state_probe.py target/debug/pqc-discovery`.

`mcp_ping.rt` is an isolated response helper for an already-validated ping envelope. It emits an empty result for an integer/string request ID, emits no response for a notification and returns an error for other methods. It is not wired into an MCP server. Its test passed; parsed output matched the local Rust reference's pre-initialize ping response for seven integer and string ID cases, including i64 boundaries, quotes, newline and UTF-8. This is narrow coverage and inherits envelope restrictions, including numeric conversion limitations.
```sh
rattle-mac run rattle-port/mcp_ping_test.rt
rattle-mac build rattle-port/mcp_ping_fixture.rt -o /tmp/mcp-ping-fixture
python3 rattle-port/mcp_ping_diff_test.py /tmp/mcp-ping-fixture target/debug/pqc-discovery
```

### Experimental MCP initialize response

`mcp_initialize.rt` is an isolated response helper, not an MCP server or dispatcher. It deliberately accepts only empty client capabilities and only the required `clientInfo` and top-level fields. It rejects extra fields that the local Rust reference accepted; it also inherits the envelope's numeric ID restrictions. Its hardcoded response reproduces the reference's advertised tools capability for differential testing only. No tools are implemented by this helper, so it must not be exposed as a live server.

On this host `mcp_initialize_diff_test.py` passed 24 selected valid version/ID combinations and eight malformed parameter cases after correcting the reference serverInfo version to `3.15.0`. It confirmed one extra-field divergence and checks a notification locally. Error message parity, other capabilities and client metadata, state, transport and wider input behavior remain unverified. No tool calls are made by the test.

```sh
rattle-mac build rattle-port/mcp_initialize_fixture.rt -o /tmp/mcp-init-fixture
python3 rattle-port/mcp_initialize_diff_test.py /tmp/mcp-init-fixture target/debug/pqc-discovery
```

The Nmap XML diagnostic has a parser-only differential harness: `nmap_xml_stdin.rt` and `rust-fixture/nmap_stdin.rs` extract targets without contacting them. On this host, `nmap_xml_diff_test.py` matched success/output for 138 selected cases (including generated status/protocol/port/service combinations) and `nmap_xml_edges_test.py` matched 16 selected edge cases. The earlier Rust oracle build failed on a fixture method typo, corrected to `add_nmap`, then both fixtures built and tests returned 0. This narrow comparison is not a security audit or broad equivalence result; FFI, resource limits, encodings, malformed/adversarial inputs, and broader CLI integration remain unverified. Do not use the XML diagnostic on untrusted input.

```sh
cargo build --offline --manifest-path rattle-port/rust-fixture/Cargo.toml --bin nmap-stdin
rattle-mac build rattle-port/nmap_xml_stdin.rt -o /tmp/nmap-rt
python3 rattle-port/nmap_xml_diff_test.py /tmp/nmap-rt rattle-port/rust-fixture/target/debug/nmap-stdin
python3 rattle-port/nmap_xml_edges_test.py /tmp/nmap-rt rattle-port/rust-fixture/target/debug/nmap-stdin
```

### Experimental Nmap XML SSH-only entry point

`pqc.rt` now uses `target_collect_mac.rt` to read Nmap XML from a bounded UTF-8 file or stdin, then routes an SSH-only collected set through the existing experimental SSH path. It emits an XML warning on stderr. A collected TLS target still causes the invocation to fail closed rather than silently dropping TLS. XML plus local inventory is routed through the existing combined path; one synthetic loopback/stub JSON comparison passed after target normalization. This is not a production or parity claim; do not use this parser on untrusted input.

The reader rejects input over 16 MiB, NUL, unsupported DTD/entity declarations and entity-reference events. It caps event depth at 64, retained events at 200,000, attributes per element at 256, and copied attribute names/values at 65,536 bytes. These conservative limits intentionally diverge from the Rust behavior. They do not establish libxml FFI safety, resource bounds under every adversarial document, encoding equivalence, or general XML parity.

Local-only checks on this host: `nmap_xml_limits_test.py` passed selected boundaries; the parser differential and edge tests still reported 138 and 16 cases with no mismatches after the limit change. `nmap_cli_diff_test.py` compared file and stdin XML-to-SSH reports with the Rust synthetic SSH fixture after normalizing only the ephemeral target; both matched. `nmap_cli_fail_closed_test.py` observed no loopback connection for mixed TLS/SSH with and without local inventory, malformed XML with a direct SSH target, and an over-cap XML set. Direct SSH and SSH-plus-local fixture regressions also passed. These are narrow fixtures, not a security audit or complete equivalence.

```sh
rattle-mac build rattle-port/pqc.rt -o /tmp/pqc-rt
rattle-mac build rattle-port/xml_events_limits_fixture.rt -o /tmp/xml-limits
python3 rattle-port/nmap_xml_limits_test.py /tmp/xml-limits
cargo build --offline --manifest-path rattle-port/rust-fixture/Cargo.toml --bin ssh-xml-cli-fixture --bin ssh-scan-fixture --bin ssh-local-cli-fixture
python3 rattle-port/nmap_cli_diff_test.py
python3 rattle-port/nmap_cli_fail_closed_test.py /tmp/pqc-rt
```


### Experimental MCP numeric ID comparison

`mcp_envelope.rt` normalizes float-form IDs only when the parsed value is integral and has magnitude below 2^53. A bounded-significand conversion approximates the current reference serde_json build; overflow and extreme exponent paths fall back to native parsing and can differ. This helper is isolated, not an MCP server; do not infer broad numeric parity. On this host `mcp_envelope_test.rt` passed and `mcp_numeric_diff_test.py` matched 133 selected and seeded numeric ping cases against the local Rust binary. No tools or endpoints were called.

```sh
rattle-mac run rattle-port/mcp_envelope_test.rt
rattle-mac build rattle-port/mcp_ping_fixture.rt -o /tmp/mcp-ping-fixture
python3 rattle-port/mcp_numeric_diff_test.py /tmp/mcp-ping-fixture target/debug/pqc-discovery
```


### Experimental MCP tools/list schema fixture

`mcp_tools_list.rt` returns a static copy of the reference tool schemas for comparison only. It is not a dispatcher or server, implements neither tool, and must not be exposed as a live server. It accepts absent/null/empty params or a null cursor, rejects text cursors, and deliberately rejects other fields and cursor types. The reference probe accepted a numeric cursor, an extra field, and empty `_meta`, so these are known divergences. On this host `mcp_tools_list_diff_test.py` matched successful parsed results and rejection status for 20 selected post-initialize requests and checked one local notification; it does not compare error text or state behavior. No tool calls are made by either probe.

```sh
python3 rattle-port/mcp_reference_list_probe.py target/debug/pqc-discovery
rattle-mac build rattle-port/mcp_tools_list_fixture.rt -o /tmp/mcp-list-fixture
python3 rattle-port/mcp_tools_list_diff_test.py /tmp/mcp-list-fixture target/debug/pqc-discovery
```

### Experimental hybrid-only loopback diagnostic

`tls_hybrid_only_fixture.rt` restricts a diagnostic OpenSSL 4 client to X25519MLKEM768 using an unsafe `SSL_CTX_ctrl` call. `sh rattle-port/tls_hybrid_only_test.sh` returned 0 on this host: the local Rust fixture negotiated X25519MLKEM768 when restricted to that group, while a server restricted to X25519 did not complete the handshake. This checks one hybrid group and one classical-only rejection, not general support detection, ABI safety, trust validation, or production readiness. The diagnostic continues despite certificate verification errors and must never authenticate a peer. It is not integrated into the CLI.

### Composed TLS loopback diagnostic

`sh rattle-port/tls_composed_test.sh` returned 0 on this host. It combines the hybrid-only diagnostic with DNS/IP identity setup, a nonblocking one-second handshake deadline, and the negotiated/certificate evidence helpers. Its synthetic loopback cases checked matching DNS and IPv4 identities and SNI, wrong DNS (verify error 62 while the inventory callback continued), classical-only rejection, and a stalled handshake timeout. The loopback address is pre-resolved; `tcp_deadline.rt` uses `connect_timeout` and shares the start time with the handshake. DNS and synchronous setup calls are not bounded by this fixture. `rattle-mac run rattle-port/tcp_deadline_test.rt` returned 0 for zero/expired deadlines, no addresses, a refused loopback address and fallback to a local listener; it did not simulate a pending TCP connect. The callback accepts certificate verification failures; this fixture must never authenticate a peer. These few cases do not establish trust, error, ownership, ABI or full deadline parity and are not a production backend. TLS remains unavailable in the entry point.
### CA bundle loader probe

`tls_ca_load_probe.sh` compares local OpenSSL 4 and Rust fixture acceptance of selected synthetic CA bundle files; it makes no connections. On this host, both rejected missing, empty, malformed PEM/DER and bundles mixing a certificate with malformed data; both loaded a generated certificate, a duplicate certificate and a key followed by a certificate. Run with `sh rattle-port/tls_ca_load_probe.sh`. These are narrow loader observations, not evidence of trust, validation, error-detail or general parser parity. The OpenSSL diagnostic is not integrated into the CLI.

### Experimental OpenSSL ownership

`tls_owner_mac.rt` owns a dynamically loaded OpenSSL 4 handle and context, creates an SSL object only after context configuration, and drops SSL, context and handle in that order. It exposes borrowed raw pointers and assumes an ABI-compatible library; callers must keep the owner alive and obey OpenSSL's lifetime rules. It does not configure trust or authenticate peers. `rattle-mac run rattle-port/tls_owner_test.rt` exercises empty/missing paths, 100 creations including early return before SSL allocation, and duplicate SSL creation rejection. `sh rattle-port/tls_owned_test.sh` exercises the owner in the same loopback-only diagnostic cases as `tls_composed_test.sh`. These smoke tests do not prove cleanup under allocation failures, panics, concurrency, pointer escape, ABI differences or leaks. This helper is not wired into the CLI and is not production-ready.

`sh rattle-port/tls_evidence_diff_test.sh` returned 0 on this host. For each of two generated self-signed loopback certificates, the owned OpenSSL diagnostic and original Rust scanner connected sequentially to the same certificate. Twelve certificate fields and three negotiated fields matched; the explicit trust anchor yielded OpenSSL verify result 0 and Rust trusted, while a different same-subject anchor yielded 18 and Rust untrusted. A modified-subject negative control was rejected. A rerun with inherited bad-signature and group overrides also passed because the server environment is isolated. Trust detail, other certificates, protocols, general parity and production safety are not established; the diagnostic callback continues verification errors and must never authenticate peers. This is not CLI integration.

`sh rattle-port/tls_owner_mock_test.sh` compiles a local C test double, not a TLS implementation, and checks event order for successful and early cleanup, duplicate creation, each of the five missing allocation symbols, injected method/context/SSL allocation failures, and a successful retry after one SSL failure. On this host it returned 0 with the expected frees and unload observed before process exit. This narrow test does not prove real OpenSSL ABI or leak safety, panic cleanup, concurrency, or raw-pointer lifetime.

The entry point's help now lists its experimental options and unavailable TLS/MCP paths. Help and version short-circuit after a syntactically valid supported prefix; an invalid prefix is rejected first. Help text and the intentionally incomplete/unversioned status differ from Rust Clap, as can unsupported prefixes and untested edge cases. `sh rattle-port/cli_help_test.sh` checks standalone and selected prefixed help/status cases, including an idle loopback listener and inventory stubs; no connection or live inventory is expected.
`sh rattle-port/tls_owned_finding_diff_test.sh` composes the owned diagnostic certificate and negotiated evidence with the Rattle finding builder. For a matching anchor, a wrong same-subject anchor, a mismatched name, an expired certificate, and a CA-signed leaf on synthetic loopback handshakes, the selected observed finding matched the Rust scanner after excluding certificate_trust_detail; a mutated-subject negative control was rejected. The fixture maps only verification results 0, 18, 62 and 10 for these cases, not general trust errors. The callback continues verification errors and must not authenticate peers. This is not CLI integration or proof of general trust, ABI, cleanup, malformed-peer, or production parity.
`mcp_sequence_fixture.rt` composes bounded framing, envelope parsing, initialize, ping, and static tools-list helpers for offline sequence testing only. Build with `rattle-mac build rattle-port/mcp_sequence_fixture.rt -o /tmp/mcp-sequence` and compare selected control messages with `python3 rattle-port/mcp_sequence_diff_test.py /tmp/mcp-sequence target/debug/pqc-discovery`. On this host the sequence matched successful responses and error codes/IDs, excluding error text; notifications had no response in the observed interval. No tool calls were sent to the reference. A fixture-only tool call was refused and a loopback listener saw no connection. The fixture advertises schemas solely for comparison and must not be exposed as a server: tools are not implemented. For six selected malformed frames, `python3 rattle-port/mcp_recovery_test.py /tmp/mcp-sequence` and the same test against `target/debug/pqc-discovery` observed no response to invalid syntax or a blank line, an invalid-request error for valid but malformed envelopes, and a successful subsequent ping. Framing failures still exit; other parse errors, error text and timing may differ, and concurrency, cancellation, complete state and JSON-RPC semantics remain unverified. This is not CLI integration.

`mcp_call_validate.rt` is a pure, isolated parameter classifier, not a dispatcher. It extracts a tool name and target string or classifies invalid call parameters, unknown tools, and invalid tool arguments; success does not validate or authorize an endpoint. `rattle-mac run rattle-port/mcp_call_validate_test.rt` exercises selected boundaries. Build `mcp_call_validate_fixture.rt` and run `python3 rattle-port/mcp_call_validate_diff_test.py /tmp/mcp-call-validate target/debug/pqc-discovery` to compare nine invalid-call categories against the local Rust reference. No endpoint string is sent to the reference in this comparison, and the fixture never executes a tool. Error details, other inputs, valid scans, protocol state and complete serde parity remain unverified. The sequence fixture uses it to form partial invalid-call responses; valid calls are still refused and no tool runs. `python3 rattle-port/mcp_sequence_invalid_call_diff_test.py /tmp/mcp-sequence target/debug/pqc-discovery` compares IDs, error codes and the isError/text-content shape for the same nine invalid calls, excluding error details. This is not CLI integration.
`mcp_sequence_fixture.rt` also parses the extracted target for invalid-target responses, but still refuses valid targets without connecting. Build `rattle-mac build rattle-port/mcp_sequence_fixture.rt -o /tmp/mcp-sequence` and run `python3 rattle-port/mcp_invalid_target_diff_test.py /tmp/mcp-sequence target/debug/pqc-discovery`. On this host, 18 selected malformed SSH/TLS target responses matched the Rust reference including text; no valid target was sent by this test. This narrow test does not establish endpoint, state, concurrency, or protocol parity, and the sequence fixture is not a server.

`mcp_report_result.rt` is a pure experimental success-response wrapper. It validates JSON and removes whitespace outside strings, retaining input escape spellings, then places that text in a JSON-RPC result. It is not a scanner or server and is not integrated. On this host, `cargo run --offline --quiet --manifest-path rattle-port/rust-fixture/Cargo.toml --bin ssh-mcp-probe > /tmp/mcp-ssh-reference.json`, `rattle-mac build rattle-port/mcp_report_result_fixture.rt -o /tmp/mcp-report-result`, and `python3 rattle-port/mcp_report_result_test.py /tmp/mcp-report-result /tmp/mcp-ssh-reference.json` passed against one synthetic loopback SSH response, plus an escaped-string and invalid-JSON case. Arbitrary escape normalization, large reports, serialization parity, and production readiness remain unverified.
`mcp_ssh_loopback_fixture.rt` constructs and validates a fixed tools/call for its own loopback listener, then composes an SSH exchange, report rendering, and the experimental MCP success wrapper. It takes no endpoint input and is not a dispatcher or server. Build `rattle-mac build rattle-port/mcp_ssh_loopback_fixture.rt -o /tmp/mcp-ssh-loopback`, run `/tmp/mcp-ssh-loopback > /tmp/mcp-ssh-rattle.json`, generate the Rust reference with the `ssh-mcp-probe` command above, and run `python3 rattle-port/mcp_ssh_loopback_compare.py /tmp/mcp-ssh-rattle.json /tmp/mcp-ssh-reference.json`. On this host the parsed responses matched after normalizing only the ephemeral loopback target, and a modified-target negative control differed. This is one synthetic exchange, not general scan, transport, state, MCP, or CLI parity.

### Synthetic trust-selection model
`tls_trust_model_test.rt` models only normalized policy/result selection from the inspected macOS `security-framework` 3.7 and `rustls-native-certs` 0.8 code: the first applicable meaningful result, default TrustRoot for no specific result, and first available user/admin/system candidate. `rattle-mac run rattle-port/tls_trust_model_test.rt` exercises selected synthetic cases.
This does not enumerate or decode CoreFoundation trust settings, load native roots, validate certificates, or prove parity for malformed values, API errors, resource ownership, or OS changes. It is not wired into TLS or the CLI.

### Read-only system certificate enumeration diagnostic
`tls_system_certs_probe.rt` calls the macOS Security and CoreFoundation APIs for the system domain only and emits sorted hexadecimal DER. `sh rattle-port/tls_system_certs_test.sh` builds it and an independent C caller, compares their nonempty DER lists byte-for-byte, and verifies a dropped-entry negative control. On the current host both returned 147 entries.
This is a diagnostic, not a root store or trust decision. The comparison is limited to this enumeration on this host. User/admin precedence, trust settings, malformed or failure paths, ABI and lifetime safety, cleanup under all conditions, and cross-OS behavior remain unverified. Nothing here is connected to the CLI or used to authenticate peers.

`sh rattle-port/tls_system_certs_mock_test.sh` injects a local C test double into a temporary copy of the diagnostic. It checks selected success, status, null, count and size failure paths, an unavailable library, and seven missing symbols and asserts the CF release event order after `run()` returns but before process exit. The mock is not Security or CoreFoundation; it does not prove real ABI, leak freedom, panic cleanup, or library-handle cleanup.

### Read-only system trust-settings diagnostic
`tls_system_trust_probe.rt` separately reads system-domain settings for enumerated certificates. It emits sorted DER plus `v0` for no selected constraint, `v1`/`v2`/`v3` for the first selected result, or `e<status>` for a settings API error. This is not a trust decision. It models the inspected policy-name/result selection only; it does not enumerate user/admin domains or implement precedence. It rejects unexpected CF types and number conversion failures rather than assuming they are valid, so malformed-value behavior is not established as Rust-equivalent.
`sh rattle-port/tls_system_trust_test.sh` compares nonempty DER/selection lists against an independent C caller and checks a dropped-entry negative control. On this host all 147 entries selected `v0`, so that comparison did not exercise result branches. `sh rattle-port/tls_system_trust_mock_test.sh` injects a local Security test double returning synthetic CoreFoundation objects. It checks selected empty, default, SSL/non-SSL, invalid, ordering and status cases and rejects selected wrong types without partial stdout. The mock does not modify the trust store.
Neither test proves native root-store parity, Rust error parity, ABI/lifetime safety, leak or panic cleanup, behavior on other OS versions, or production readiness. These diagnostics are not connected to TLS or the CLI and must not authenticate peers.

### Read-only native-roots comparison diagnostic
`tls_native_roots_mac.rt` separately enumerates user, admin and system domains, keeps the first successful selection for each DER, and returns sorted DER byte vectors for default, TrustRoot and TrustAsRoot selections. `tls_native_roots_probe.rt` is a thin hex-output wrapper around the module. It is a comparison diagnostic, not a trust store or authentication implementation. It skips failed domains and certificates and reports only an error count, not Rust error details; errSecNoTrustSettings is treated as an empty domain. It rejects some malformed values instead of establishing Rust-equivalent behavior. Do not use its output to authenticate peers.
`sh rattle-port/tls_native_roots_test.sh` builds offline and compares its nonempty sorted output byte-for-byte with a `rustls-native-certs` 0.8 reference, with SSL_CERT_FILE and SSL_CERT_DIR unset. It requires zero reported errors from both and checks a dropped-entry negative control. On this host both returned 147 entries. `sh rattle-port/tls_native_roots_mock_test.sh` injects synthetic CoreFoundation objects through a temporary mock Security library and checks selected domain precedence, denial, default/trust results, skipped status errors, empty enumeration, and selected malformed arrays. It does not modify the trust store.
These tests do not establish broad platform, error, ownership, ABI, panic-cleanup or trust-policy parity. The live host did not exercise conflicting user/admin settings. This code is not wired into TLS or the CLI; TLS and MCP remain incomplete and fail closed.

### Experimental DER store diagnostic
`tls_der_store_mac.rt` adds bounded DER vectors to an unused OpenSSL 4 owner using dynamically resolved parser, store and free functions. It rejects invalid lengths, trailing data and calls after SSL creation. An error can leave a partially populated store, so the caller must discard the owner. This is an isolated diagnostic, not a TLS or CLI integration.

`sh rattle-port/tls_der_store_test.sh` checks a generated certificate, empty/malformed/trailing DER, rejection after SSL creation, a read-only native-root load and synthetic loopback handshakes with matching and unrelated anchors. On this host it added 147 native entries and observed verification codes 0 and 18 for the two loopback cases. The inventory callback continues verification errors and must not be used to authenticate peers.

`sh rattle-port/tls_der_store_mock_test.sh` injects a local test double, checking event order before process exit for success, null store, parse failures including after a prior addition, trailing data, add failure, invalid counts and lengths, post-SSL use and each missing symbol. The double performs no TLS or real DER parsing. These tests do not prove OpenSSL ABI/ownership, all failure or panic cleanup paths, native trust semantics, environment overrides, malformed-peer behavior, Rust parity or production safety. TLS and MCP remain incomplete and fail closed.

### Experimental PEM groundwork

`tls_base64.rt` and `tls_pem_scan.rt` are isolated public-data parsing experiments, not a root loader or peer authentication. The scanner returns sorted, deduplicated certificate byte vectors and an error count; it does not validate DER. `sh rattle-port/tls_base64_diff_test.sh` compares 468 synthetic payloads with the offline rustls-native-certs reference. `sh rattle-port/tls_pem_diff_test.sh` compares 221 synthetic framing, multiple-section, malformed and recovery cases and checks known success/failure outputs. These tests are finite, not proof of equivalence. Error details are not reproduced, and the scanner rejects whole inputs above 16 MiB, unlike the reference's 256 MiB per-section limit. File, directory and environment override selection are not implemented. Do not connect this scanner to TLS authentication or the CLI on the basis of these tests.

## Experimental PEM groundwork



`tls_base64.rt` decodes public base64 data. `sh rattle-port/tls_base64_test.sh` runs unit checks and compares 468 synthetic payloads with the offline rustls-native-certs reference. Error details are not compared.



`tls_pem.rt` scans an in-memory byte slice for PEM sections and returns certificate bytes plus an error count. `sh rattle-port/tls_pem_test.sh` runs unit checks and compares 311 synthetic framing, recovery and multi-section inputs with the offline reference. The fixture sorts and deduplicates output for comparison. These tests are not exhaustive and do not validate DER.



The scanner intentionally rejects input over 16 MiB and section bodies over 8 MiB, stricter than the reference. Error detail, all malformed inputs, and secret-section decoding parity are unproven. The fixture now uses `tls_pem_io.rt` to read at most 16 MiB plus one byte; tests cover the boundary, missing file, directory read, fragmented input, and an injected read failure after a complete section. File opening can block or race, and there is no directory loader or environment override selection yet. None of this is a trust store, peer authentication, production TLS or CLI integration; TLS and MCP remain fail-closed.

### Experimental environment override diagnostics

`tls_env_paths.rt` selects the `SSL_CERT_FILE` and colon-separated `SSL_CERT_DIR` paths using OS strings; an empty file value is still an override, while empty directory components are ignored. `tls_env_paths_test.sh` checks selected values (including non-UTF-8 environment bytes) and a few observable override cases against offline rustls-native-certs. It does not read these paths itself.

`tls_env_pem.rt` is an isolated Darwin-specific experiment that consumes selected paths and returns sorted, deduplicated PEM certificate bytes. It rejects errors without returning partial results, uses device/inode identity for hardlinks, skips non-regular directory entries, and rejects symlinks. It bounds directories (32), entries (256), per-file input (16 MiB), total input (32 MiB), and certificate count (4096). These restrictions deliberately differ from Rust, which follows symlinks and may return partial results with errors. `tls_env_pem_test.sh` compares a few clean synthetic layouts with the offline Rust reference and exercises selected rejection cases. This is not a DER validator, trust store, peer authenticator, or CLI integration.

The loader's filesystem checks are not race-safe. Critically, `tls_open_flags_test.sh` currently fails: on this compiler, the minimal `OpenOptionsExt::custom_flags(0x104)` fixture opened a symlink, while the same source compiled by Rust rejected it. The flags requested are Darwin `O_NONBLOCK | O_NOFOLLOW`; do not assume either is enforced by Rattle. The loader's prechecks cannot close the race and a changing path could still block or resolve unexpectedly. Do not use it with untrusted or changing paths or for authentication. Directory races, flag semantics, cleanup, error parity, boundary coverage, and cross-platform behavior remain unverified. TLS and MCP CLI paths remain unavailable and fail closed.

### Native open diagnostic

`tls_nofollow_fixture.rt` is an isolated macOS experiment, not a trust loader or CLI component. It resolves native `open` from libSystem with Darwin `O_NOFOLLOW | O_NONBLOCK`, wraps the returned descriptor as a `File`, checks regular-file metadata, and reads at most 1025 bytes. `sh rattle-port/tls_nofollow_test.sh` builds it and checks selected regular-file sizes, final symlinks, missing paths, a directory, a FIFO, a UTF-8 path, and repeated calls with a 64-descriptor limit. A native Python open also rejects the final symlink. The original non-UTF-8 filename test could not be created on this host and is not covered.

This does not make the environment loader safe: the test deliberately shows a parent-directory symlink is followed. Hard links, directory races, replacement and mutation of files, other special files, byte identity, all error paths, descriptor ownership, ABI and shim behavior across versions remain unproven. The repeated-call check is not a general leak or panic-cleanup proof. Do not use this diagnostic for untrusted paths or authentication; TLS and MCP remain incomplete and fail closed.

`tls_nofollow_any_fixture.rt` is another isolated macOS experiment. It calls native `open` with `O_NOFOLLOW_ANY | O_NONBLOCK`, then checks the descriptor is a regular file and performs a bounded read. `sh rattle-port/tls_nofollow_any_test.sh` checks selected regular-file sizes, final and parent symlinks, missing paths, directory, FIFO, UTF-8 and repeated calls. The synthetic test uses a physical temporary path; a native Python open independently checks the regular file and those symlink cases. On this host combining `O_NOFOLLOW_ANY` with `O_NOFOLLOW` returned EINVAL even for a regular file, so the latter is not combined.

This is not wired into the environment loader, TLS, or CLI. Rejecting all symlink components is stricter than the Rust reference and may reject normal paths. The checks do not prove hard-link identity, directory enumeration safety, mutation/race handling, descriptor ownership on all failure and panic paths, ABI or behavior across macOS versions. Do not use this diagnostic as a trust loader or for authentication. TLS and MCP remain fail-closed.

### Isolated pinned-directory open diagnostic

`tls_openat_pin_fixture.rt` opens a directory with macOS `O_DIRECTORY|O_NOFOLLOW_ANY|O_CLOEXEC`, then opens one validated single-component name relative to that descriptor with `O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC`. It rejects non-regular files and data over 1024 bytes. This is an isolated diagnostic, not a trust loader or CLI integration.

`sh rattle-port/tls_openat_pin_test.sh` tests a regular file, invalid names, a missing entry, a final symlink, a directory, FIFO, oversized data, a symlinked directory, and replacement of the original directory path after the descriptor is open. In the replacement case it reads the old directory's file. These are selected synthetic cases on this host, not a proof of safety or parity.

The diagnostic does not enumerate a directory. Hard links, concurrent modification of files, descriptor and FFI lifetimes, panic cleanup, error details, other OS versions, and parity with the Rust loader remain unverified. It deliberately rejects symlinks that the Rust implementation may follow. Do not use it for authentication or expose it as a production loader.

### Isolated pinned-directory enumeration diagnostic

`tls_readdir_fixture.rt` uses `fdopendir` and `readdir` on a no-symlink directory descriptor and buffers up to 256 names before returning them. `sh rattle-port/tls_readdir_test.sh` compares synthetic names with Python `os.listdir`, including Unicode, a newline, a FIFO, a subdirectory and a symlink; it checks missing and rejected directory paths, the 256/257 boundary, and replacement of the directory path after opening. The replacement case enumerates the original directory.

This diagnostic does not open entries and is not wired into the loader, TLS or CLI. Its dirent offsets and endianness are based on this macOS ARM64 host's SDK, not a portable ABI. Mutation during enumeration, hardlinks, malformed native records, errors and failure cleanup, lifetimes, concurrency, panic behavior, and Rust parity remain unverified. Do not use it for authentication or production loading.

`python3 rattle-port/tls_readdir_mock_test.py` builds a local test double and a temporary diagnostic copy. It checks pre-exit call order for selected successful, open failure, fdopendir failure, null errno, readdir error, malformed length/name, missing-library and missing-symbol cases. This checks the mock contract only: it does not establish real libc ABI, leak freedom, panic cleanup, or correctness under concurrent mutation.

The isolated `tls_dir_read_fixture.rt` combines pinned directory enumeration with descriptor-relative, no-follow opens and bounded reads. `sh rattle-port/tls_dir_read_test.sh` compares selected clean synthetic directories to Python and exercises directory-path replacement, child symlink and regular-file replacement, non-regular entries, 256-entry and byte limits, and staged failure output. The replacement tests show a pinned directory but not a snapshot of children: a regular file replaced after enumeration is read as the new file. This diagnostic is not integrated and must not authenticate peers. Hard links, concurrent mutation, raw ABI/ownership, panic cleanup, real libc errors and cross-version behavior remain unproven; the stricter rejection behavior is not Rust parity.

`python3 rattle-port/tls_dir_read_mock_test.py` builds a local test double and an instrumented temporary diagnostic. Selected fake failures and missing symbols check directory-guard event order before exit; for success, non-regular and oversized child cases, `fcntl` checks that the returned real child descriptor has closed. A temporary deliberately leaked-reader negative control is detected. This tests that contract on this host only, not actual libc ABI, all real error paths, panic cleanup, race freedom or production suitability.
The same mock harness also injects a read failure using a write-only child descriptor and checks its pre-exit closure.

`tls_dir_read_mac.rt` is a separate experimental bounded reader derived from the diagnostic. Caller-supplied limits are capped at 256 entries, 16 MiB per file and 32 MiB total; a hook exists only for synthetic synchronization. Because this Rattle build reports Linux/x86_64 through its std shim on this Mac, the module instead queries native `sysctlbyname` for Darwin, arm64 and an untranslated process, failing closed on an unexpected result. `sh rattle-port/tls_dir_read_module_test.sh` and `python3 rattle-port/tls_dir_read_module_mock_test.py` exercise selected limits, replacement cases and injected host-check failures; they passed on this host. The check is not proof of dirent ABI stability or safety on other OS versions, and the module duplicates the diagnostic for now. It is not a trust loader, authentication path or CLI integration. Hard links, concurrent mutation, real error/cleanup coverage, raw FFI and broad Rust parity remain unproven.

`tls_pinned_dir_pem.rt` is an experimental offline composition of the pinned directory reader and PEM scanner for one directory. It stages sorted, deduplicated raw certificate bytes; it rejects read or parse errors, more than 256 entries, more than 16 MiB per file, more than 32 MiB total, and more than 4096 certificate sections before deduplication. The scanner stops accumulating at the remaining section limit and reports an exceeded flag; callers must discard the partial vector if it is set. `sh rattle-port/tls_pinned_dir_pem_test.sh` compared selected clean synthetic layouts with the offline Rust native-roots reference and exercised malformed input, symlinks, FIFO, size, entry and section limits, including a limit across files. It passed on this host. This isolates only a single directory and does not implement environment override selection, validate DER, build a trust store, authenticate peers or integrate with the CLI. It rejects symlinks rather than matching Rust behavior; children are not a snapshot and hard links, concurrent mutation, raw ABI, resource/panic safety and broad parity remain unproven.

`tls_single_read_mac.rt` is an isolated bounded file-read experiment, derived from the no-follow diagnostic. It shares the native host check, uses Darwin `O_NOFOLLOW_ANY`, `O_CLOEXEC` and `O_NONBLOCK`, checks the opened descriptor is regular, and returns at most a caller limit capped at 16 MiB. `sh rattle-port/tls_single_read_test.sh` passed selected synthetic symlink, FIFO, missing, size, content and zero/max limit cases plus repeated calls under an fd limit. `python3 rattle-port/tls_single_read_mock_test.py` used a test double to check selected host/open errors and before-exit fd closure on success, nonregular, oversized and injected read-failure paths; a control reoccupied the fd to verify the check. These observations are not proof of actual libc ABI, all cleanup paths, concurrent mutation or hard-link identity. It intentionally rejects symlink components unlike Rust and is not integrated into an override loader, trust store, authentication or CLI.

`tls_pinned_env_pem.rt` is an experimental offline composition of override path selection, the bounded no-follow single-file reader, pinned directory reader and PEM scanner. It stages sorted/deduplicated raw certificate bytes, rejects errors without returning partial output, and applies caps of 32 directories, 256 total entries, 16 MiB per file, 32 MiB total and 4096 certificate sections before deduplication. `sh rattle-port/tls_pinned_env_pem_test.sh` passed selected file-only, multiple-directory and combined clean synthetic comparisons with the offline Rust reference, and fail-closed tests for malformed input, symlinks, FIFO, and global directory/entry/byte/section bounds. It is deliberately stricter than Rust and does not preserve Rust partial errors or symlink behavior; it does not deduplicate file identities. Directory children are not a snapshot. FFI/ABI, hard links, concurrent mutation, panic cleanup, error detail and broad parity remain unproven. This is not DER validation, a trust store, TLS authentication or CLI integration.

`tls_root_select_mac.rt` is an experimental raw-root selector: an SSL_CERT_FILE or nonempty SSL_CERT_DIR override uses the pinned PEM loader; otherwise it uses macOS native roots. It rejects native enumeration errors and override errors rather than returning partial roots or falling back. `sh rattle-port/tls_root_select_test.sh` compares the no-override result to the native probe on this host, checks selected synthetic combined, empty, malformed and missing overrides, and uses a test double for the native-partial-error branch. `sh rattle-port/tls_selected_store_test.sh` composes the selector with the diagnostic DER store and local loopback client: matching generated file/directory anchors yielded verify_error=0, unrelated and native roots yielded 18, and malformed override was rejected without a handshake. Empty roots and DER/store limits can reject cases the raw selector accepts. The store can be partially mutated on failure and its owner must be discarded. The loopback callback continues verification errors: this is NOT authentication. Symlink/partial-error behavior differs from Rust; mutation, hardlinks, FFI/ABI, ownership, panic cleanup, trust policy and broad parity remain unproven. This remains isolated, not TLS or CLI integration.

### Experimental explicit CA input diagnostic
`tls_trust_inputs_mac.rt` selects an explicit CA PEM file in preference to environment/native roots, or delegates to `tls_root_select_mac` when no CA file is given. It returns decoded bytes only: it does not validate DER or authenticate peers. It rejects symlink paths, read/PEM errors, empty input, files over 16 MiB and more than 4096 certificate sections. These bounds and fail-closed behavior differ from the Rust implementation.

`sh rattle-port/tls_trust_inputs_test.sh` checks synthetic file selection, precedence, error and limit cases. The diagnostic loopback fixture supports `--ca-pem` with `PQC_FIXTURE_CA_FILE`; `sh rattle-port/tls_ca_store_test.sh` checks matching and unrelated synthetic CA files against conflicting environment overrides, plus malformed PEM, invalid DER, and valid-plus-invalid DER rejection before handshake. Store failures discard the owner because addition can partially mutate it. The callback deliberately continues verification errors: these tests are not peer authentication, TLS/CLI integration, or proof of Rust parity, FFI/ABI/ownership, path-race or panic safety.

`sh rattle-port/tls_ca_finding_diff_test.sh` composes the explicit CA selector and DER store into the owned finding fixture and compares selected finding fields to the original Rust scanner on sequential local handshakes: matching and unrelated anchors, name mismatch, expired leaf and CA-signed leaf. It also supplies conflicting or missing environment overrides, and rejects a mutated-subject negative control. The comparison deliberately excludes `certificate_trust_detail`; it does not establish general trust or error parity. The fixture's callback continues errors and must not be used to authenticate peers.

`sh rattle-port/tls_env_finding_diff_test.sh` compares the selected-root finding fixture to a Rust test client using `load_trust(None)` on sequential local handshakes. Clean file-only, directory-only, combined, unrelated-file and native-root cases matched selected finding fields except `certificate_trust_detail`; a mutated-subject control was rejected. This covers only those layouts and this host, not malformed overrides or general trust parity. In particular, the fixture aborts on root selection/store errors whereas Rust can report trust unavailable while still gathering evidence. Selection remains experimental and stricter about symlinks, bounds, and errors; the callback continues verification errors and must not authenticate peers.
The loopback-only owned finding fixture also has an opt-in `--unknown-on-selection` diagnostic mode: a root-selection error permits evidence gathering with an empty store and reports unknown rather than trusted. `sh rattle-port/tls_unavailable_finding_test.sh` compares selected fields (excluding trust detail) to the original Rust test client for missing, malformed and valid synthetic SSL_CERT_FILE inputs on sequential local handshakes. A mixed valid/invalid DER store must fail before the handshake without emitting a finding. The environment and explicit-CA finding regression scripts also passed after this change. These examples do not prove general error or trust parity: the stricter selector can fail in cases Rust accepts, and OpenSSL verification is deliberately continued by the fixture callback. This is not peer authentication or integrated TLS/CLI behavior.

`tls_default_finding_fixture.rt` is a loopback-only OpenSSL diagnostic using default groups rather than forcing hybrid. `sh rattle-port/tls_default_finding_diff_test.sh` compares selected finding fields (excluding trust detail) against the Rust scanner for X25519, secp256r1 and secp384r1 with five synthetic trust/name/chain cases per group; a mutated-subject control is rejected. It is not TLS CLI integration, authentication, general parity or production readiness: the callback continues verification errors and trust/error/ABI/ownership and timeout semantics remain unproven.

`tls_observe_mac.rt` is an experimental inventory-only observation helper over an already connected stream. The loopback fixture composes explicit-CA selection, a deadline, OpenSSL observation and finding rendering; the verification callback continues errors, so it must NEVER authenticate a peer. `sh rattle-port/tls_observe_diff_test.sh` compares selected finding fields except `certificate_trust_detail` with the original Rust scanner for five synthetic trust/identity/chain cases across X25519, secp256r1 and secp384r1. `sh rattle-port/tls_observe_hybrid_diff_test.sh` exercises the same five cases with X25519MLKEM768 and checks that a hybrid-only client rejects a classical-only server without emitting a finding. Both include a mutated-subject negative control. These tests are local and narrow: FFI/ABI/ownership, timeout, trust-policy/error semantics, path mutation and general parity remain unproven. The helper now feeds the experimental TLS-only CLI path described at the top; it is not production-ready.

Interactive text reports emphasize observed quantum-vulnerable leaf certificate authentication and other high-priority findings with labels and red headings. The high-priority label also covers non-quantum concerns, such as certificate trust. Set a nonempty `NO_COLOR` or use `TERM=dumb` to keep the labels without ANSI colors. Redirected text, JSON and CBOM remain unstyled. Unknown observations are not labeled as vulnerable. These are diagnostic findings, not site-wide claims.
