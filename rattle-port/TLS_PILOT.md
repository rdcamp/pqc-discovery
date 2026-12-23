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

FFI ownership and ABI, failure paths, deadlines, trust-policy equivalence, diverse chains and real deployment conditions remain to be reviewed and tested. Mixed modes and MCP remain outside this pilot. Changes are local; review and cross-platform testing are needed before client use.
## Automated fixture matrix

`.github/workflows/rattle-tls-pilot.yml` is configured for pushes to
`tls-pilot-validation` and manual dispatch when present on the default
branch. It uses a GitHub-hosted macOS 15 ARM runner and fetches locked
Rust fixture dependencies. It no longer provisions Rattle Mac or
OpenSSL; the scripts still require those tools and the expected OpenSSL
4 dylibs. The hosted workflow is therefore not currently self-sufficient.
The first hosted run failed at the tap pin fetch before the tests ran.
`
The job runs `tls_empty_roots_test.sh`, `tls_observe_diff_test.sh`, and
`tls_observe_hybrid_diff_test.sh` separately, including their negative
controls, and checks that the fixture lockfile did not change. The scripts
use synthetic loopback servers and compare selected fields with the Rust
client, excluding trust-detail text. A hosted run must pass before claiming
CI success. This matrix is not peer authentication, broad parity, or a
production-readiness or client-wide claim.
