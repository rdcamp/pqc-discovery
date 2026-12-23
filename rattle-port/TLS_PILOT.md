# Narrow TLS pilot
2026-12-23 UTC | Local macOS | Synthetic loopback only | Branch: tls-pilot-validation

## Review findings
Empty selected trust roots: the OpenSSL store now accepts an empty selected set rather than failing before the handshake. In the loopback regression, empty file and directory selections produced observed, untrusted findings; a missing file produced unknown trust; the matching CA produced trusted findings.

Target deduplication: per-protocol hash indexes replace repeated linear scans while ordered vectors preserve output order. Read-only accessors prevent callers from desynchronizing the vectors and indexes.

## Evidence
`tls_empty_roots_test.sh` passed for file, directory, missing and matching-CA cases, checking both TLS and hybrid findings and the negotiated hybrid group.

`tls_observe_diff_test.sh` and `tls_observe_hybrid_diff_test.sh` passed against the Rust loopback inventory client. They cover X25519, secp256r1, secp384r1 and X25519MLKEM768 with trusted, untrusted, wrong-name, expired and chain fixtures. The comparator checks the finding except trust-detail text; a mutated-field negative control was rejected. The hybrid suite also rejected a classical-only server.

OpenSSL 4.1.1 `s_client` on the same hybrid loopback fixture independently reported TLS 1.3, TLS_AES_256_GCM_SHA384, X25519MLKEM768 and successful localhost verification, matching the Rattle observation. The first CLI run exited 1 after an unexpected EOF from the fixture; a fresh run with `-ignore_unexpected_eof` exited 0. This does not validate clean shutdown. The CLI shares the OpenSSL backend with Rattle, so it is a tool cross-check, not an independent cryptographic implementation.

`target_set_test.rt` passed at 65,536 synthetic targets, including ordering, duplicate-at-limit and cross-protocol limit checks. One local execution took 0.20 seconds; this is not a production benchmark. `integration_test.rt`, `target_collect_test.rt`, `nmap_model_test.rt` and `nmap_xml_test.rt` also passed after the accessor refactor.

## Coverage and limits
These results establish selected fixture behavior, not full Rust parity, platform coverage or a client-wide PQC assessment. No external endpoint or client inventory was probed. The diagnostic handshake can continue after verification errors and is not peer authentication. Revocation is not checked; unknown is not safe; a failed probe does not prove an algorithm unsupported. A negotiated hybrid key exchange does not make certificate authentication post-quantum.

FFI ownership and ABI, failure paths, deadlines, trust-policy equivalence, diverse chains and real deployment conditions remain to be reviewed and tested. Mixed modes and MCP remain outside this pilot. Changes are on the pilot branch; review and cross-platform testing are needed before client use.
## Automated fixture matrix

`.github/workflows/rattle-tls-pilot.yml` is configured for pushes to
`tls-pilot-validation` and manual dispatch when present on the default
branch. It uses GitHub-hosted macOS 15 ARM, provisions Rattle Mac 0.1.1
from a pinned Homebrew tap and OpenSSL@4, and fetches locked Rust fixture
dependencies. The first hosted run failed before tests due to a mistyped
tap commit; the corrected pin matches the remote and local tap. Hosted run 51238991259 passed on commit 2632a3b.
``
The job runs `tls_empty_roots_test.sh`, `tls_observe_diff_test.sh`, and
`tls_observe_hybrid_diff_test.sh` separately, including their negative
controls, and checks that the fixture lockfile did not change. The scripts
use synthetic loopback servers and compare selected fields with the Rust
client, excluding trust-detail text. CI results apply to the tested commit.  This matrix is not peer authentication, broad parity, or a
production-readiness or client-wide claim.

Hosted run 51234315323 passed on 7a79547 for the three original fixtures and lockfile check. The workflow also runs `tls_deadline_test.sh`: success, silent and trickling peers, and zero timeout against the handshake helper on loopback. This does not establish end-to-end scan, DNS or connect deadline coverage; hosted run 51235881892 passed this step at 668fab2.

The workflow also runs `tls_unavailable_finding_test.sh`, covering missing, malformed and valid selection plus explicit store-error loopback cases. These matched the Rust findings except trust detail locally; hosted run 51235881892 passed this step at 668fab2.

The workflow also runs `tcp_deadline_test.rt` and `tls_composed_test.sh`. Locally these passed for pre-resolved loopback connector cases and a composed synthetic TLS fixture covering identities, group selection and a stalled handshake. They do not establish DNS, pending TCP connect, production backend or end-to-end scanner coverage; hosted run 51235881892 passed these steps at 668fab2.

The workflow also runs `tls_cli_identity_test.sh`: with a synthetic X25519MLKEM768 loopback server and its CA selected, the CLI reports observed TLS and hybrid findings as trusted for matching localhost and untrusted for an IP mismatch. Both cases passed locally; hosted run 51238991259 passed this step on 2632a3b. It does not establish general certificate-policy or platform coverage.

## Controlled loopback comparison and trust-store diagnostics

On 2026-12-23, a local OpenSSL 4.1.1 server used a fresh self-signed RSA-2048 certificate with DNS SAN `localhost`. Against that synthetic endpoint, testssl.sh 3.2.5 (`-S --add-ca`) and the Rattle CLI (`SSL_CERT_FILE`) agreed on a valid chain and hostname for `localhost`; with `127.0.0.1`, Rattle reported untrusted and testssl reported a hostname mismatch. testssl warned that an IP target can affect results. These commands do different work; their times and coverage are not comparable, and one case does not establish product superiority or PQC parity.

A CA path containing a symlink produced an unknown trust result. The file reader still uses Darwin `O_NOFOLLOW_ANY`; it does not follow symlinks. An `ELOOP` failure now identifies a symlink in the path or a symlink loop, while other open failures remain generic. Directory-read diagnostics are unchanged. The single-read and no-follow fixtures and mock cleanup checks passed locally; the CLI regression also passed with matching, mismatched and symlinked-CA cases. The workflow includes these tests, and hosted run 51238991259 passed them on commit 2632a3b.

To repeat this narrow comparison from the repository root, run `sh rattle-port/tls_testssl_loopback_compare.sh`. It was designed for Rattle Mac, OpenSSL 4, testssl.sh 3.2.5, Python 3 and macOS `lsof`; `OPENSSL_BIN` overrides the default Homebrew OpenSSL path. It creates and removes valid and expired self-signed loopback fixtures, checks hostname, IP and expiry outcomes with OpenSSL, and compares Rattle's TLS findings with testssl's hostname, chain, RSA key algorithm and signature records. This local-only check is not in hosted CI and does not measure speed, full coverage or PQC parity.

A separate synthetic self-signed localhost certificate expired on 2021-01-01. OpenSSL verify returned error 10; Rattle reported untrusted with that result and the same not-after date. testssl reported hostname OK, an expired chain and a CRITICAL expiration status. This is one additional case, not a broad coverage or speed benchmark.

The CLI regression now also checks an expired self-signed localhost fixture with the hybrid group. Both TLS findings report untrusted with OpenSSL result 10 and the known 2021-01-01 not-after. It passed locally and in the CLI identity step of hosted run 51239967562 on 6c2674d.
