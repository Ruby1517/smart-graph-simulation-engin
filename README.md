# Smart Graph Simulation & Network Forensics Engine

This C++17 command-line tool performs offline investigations of network connection logs. It captures and hashes evidence, builds a communication graph, detects possible port scans, and writes investigation reports. Alerts are indicators that require investigation and do not establish malicious activity.

## Build and test

On macOS, use the Xcode Command Line Tools and install the dependencies with Homebrew.

```sh
xcode-select --install
brew install cmake openssl@3 python
```

On Ubuntu, install the compiler and development dependencies.

```sh
sudo apt update
sudo apt install build-essential cmake libssl-dev python3
```

The build requires a C++17 compiler, CMake 3.16 or later, and OpenSSL Crypto. Python 3 is used by CTest for the CLI integration tests. Configure with `-DBUILD_TESTING=OFF` to build without the test dependency. Run the correctness suite with assertions enabled.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
```

If CMake cannot find Homebrew's OpenSSL, configure with `-DOPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"`. You can run `./build/graph` directly or install the executable under a user-owned prefix.

```sh
cmake --install build --prefix "$HOME/.local"
"$HOME/.local/bin/graph" --version
```

## Command-line usage

```sh
./build/graph --help
./build/graph --version
./build/graph analyze --input data/network_traffic.csv --format csv \
  --port-threshold 5 --window 60 --output /tmp/csv-investigation.json
./build/graph analyze --input data/sample_conn.log --format zeek \
  --port-threshold 5 --window 60 --output /tmp/zeek-investigation.txt
```

CSV and Zeek connection-log analyses require all five options shown above. The threshold is an integer from 1 to 65,536 distinct destination ports for one directed source/destination pair. The observation window is a positive integer in seconds and includes its endpoint. Exit status `0` means success, `1` means an analysis or I/O failure, and `2` means invalid arguments. An analysis with no alerts succeeds.

| Input format | Supported data |
| --- | --- |
| `csv` | Comma-delimited records with the exact header `timestamp,sourceIP,destinationIP,sourcePort,destinationPort,protocol,bytesTransferred`. The reader supports CRLF line endings and simple unquoted fields. |
| `zeek` | Tab-separated ASCII Zeek `conn.log` files with a `#fields` header, decimal Unix timestamps, originator and responder addresses, ports and byte counts, protocol, and connection state. |
| `zeek-dns` | Tab-separated ASCII Zeek `dns.log` files. See [DNS forensics](#dns-forensics) for options. |
| `zeek-http` | Tab-separated ASCII Zeek `http.log` files. See [HTTP forensics](#http-forensics) for options. |

### Observation timestamps

- CSV accepts `YYYY-MM-DD HH:MM:SS` or `YYYY-MM-DDTHH:MM:SS`, optionally followed by a fraction of 1–9 digits and `Z` or a numeric offset `±HH:MM`. An omitted timezone means **UTC**. For CSV recorded in local wall time, include the original numeric offset on every row, including the correct offset during daylight-saving transitions. Setting `TZ` has no effect on interpretation.
- Zeek timestamps are signed decimal Unix seconds, with an optional fraction of 1–9 digits. They represent absolute UTC instants. Both formats support UTC years 0001–9999. Invalid dates, leap seconds, timezone names or abbreviations, `-00:00` (unknown offset), extra timestamp whitespace, and fractions beyond nanoseconds are rejected with line context.
- Detection sorts UTC instants, uses input order to break timestamp ties, and includes events exactly on the configured window boundary. JSON reports retain the source values in `first_seen` and `last_seen` and add normalized UTC in `first_seen_utc` and `last_seen_utc`. The text report labels both representations.

Use a `.json` destination for a machine-readable report or `.txt` for a plain-text report. Both include the scan settings, traffic statistics, alerts, evidence filename, SHA-256, snapshot ID, byte size, UTC capture times, and applicable integrity warnings. The destination directory must exist. Add `--overwrite` to replace an existing regular report. The CLI publishes each completed file atomically and rejects destinations that refer to source evidence. The original inputs are read through snapshots.

User evidence has unknown locations in the current CLI. Reports omit geographic features without location data. Run the sample demonstration from the repository root to generate both reports and the three GeoJSON files using the sample coordinates.

```sh
mkdir -p /tmp/graph-demo
./build/graph demo --output-dir /tmp/graph-demo
```

The demo defaults to `data/` for output and uses the same overwrite rule for each file. Its coordinates are synthetic. Each demo file is published individually.

### Known limitations

- Inputs are regular local files. The CLI supports one evidence file per analysis. Live capture, PCAP, and native Zeek JSON are outside the supported formats.
- Snapshotting protects the bytes used in the analysis and digest. Detection of changes during capture is best effort. The working snapshot uses temporary disk space and parsed records remain in memory.
- JSON output requires valid UTF-8. Output publication without `--overwrite` requires a destination filesystem that supports hard links.

## DNS forensics

Analyze a Zeek ASCII TSV `dns.log` with the existing CLI. The repository's synthetic fixture uses reserved domains and addresses and produces six indicators with the defaults.

```sh
./build/graph analyze --input tests/fixtures/dns/synthetic.tsv --format zeek-dns \
  --output /tmp/dns-investigation.json
./build/graph analyze --input tests/fixtures/dns/synthetic.tsv --format zeek-dns \
  --dns-window 60 --dns-failures 10 --output /tmp/dns-investigation.txt
```

The importer follows the [Zeek DNS log field definitions](https://docs.zeek.org/en/current/scripts/base/protocols/dns/main.zeek.html) and discovers columns from `#fields`. It requires `ts`, `id.orig_h`, `id.resp_h`, and `query`, accepts the numeric or named query type and response code, and reads `answers` and `TTLs` when present. Missing response codes are counted separately from explicit failures. Zeek escape sequences remain visible as logged. Invalid rows fail the import with the physical source line number. JSON retains every DNS observation in UTC order alongside its original epoch string and source line. The evidence entry provides the snapshot ID and SHA-256 for the captured bytes. The original log is needed to verify the source line.

| Indicator | Default threshold and scope | Possible benign explanation |
| --- | --- | --- |
| High query rate | 100 query records per originator | A busy resolver or monitoring burst |
| Repeated failures | 10 explicit non-success responses per originator | Search suffixes, typos, or an outage |
| Distinct subdomains | 20 distinct names per originator and two-label suffix | Customer-specific hosts or cache-busting |
| DGA-like label | At least 18 ASCII alphanumeric characters and four digits in the first label, with at least one letter | Generated identifiers or tracking labels |
| Low TTL and answer rotation | Four distinct IP answers with TTLs at or below 30 seconds across at least two different IP answer sets, per originator, resolver, and domain | CDNs or failover |
| Unusual TXT activity | 10 TXT queries per originator | Email authentication and domain verification |

Aggregate rules use rolling, inclusive 60-second UTC windows by default. Each rule reports its strongest qualifying window per group, with example physical line numbers. The DGA rule reports the first matching observation per originator and domain. See `graph --help` for threshold flags. Thresholds represent heuristics. Review each indicator in the context of the host's expected behavior and the coverage of the capture.

The optional `dns` section extends schema v1. Existing connection statistics and GIS keep their original meaning. DNS captures are analyzed independently from connection logs. Two-label suffix grouping does not model public suffixes. Capture gaps, resolver caching, and encrypted DNS can limit visibility. The module does not infer payload contents or confirm tunneling, DGA use, or fast flux.

## HTTP forensics

Analyze a Zeek ASCII TSV `http.log` through the existing CLI. The synthetic fixture uses reserved test domains and addresses.

```sh
./build/graph analyze --input tests/fixtures/http/synthetic.tsv --format zeek-http \
  --output /tmp/http-investigation.json
./build/graph analyze --input tests/fixtures/http/synthetic.tsv --format zeek-http \
  --http-window 60 --http-errors 10 --output /tmp/http-investigation.txt
```

The importer follows the [Zeek HTTP log field definitions](https://docs.zeek.org/en/current/scripts/base/protocols/http/main.zeek.html). It discovers columns from `#fields`, requires `ts` and `id.orig_h`, and requires a `method` or `uri` column to identify the format. Responder, ports, UID, method, host, URI, referrer, User-Agent, status, body lengths, and MIME vectors are retained when available. Invalid rows fail with their physical line number. The snapshot SHA-256 covers the original bytes, and the original epoch string appears alongside UTC in each JSON observation. Zeek escape sequences remain as logged.

| Indicator | Default |
| --- | --- |
| High request rate | At least 100 HTTP records per originator |
| Repeated HTTP errors | At least 10 recorded 4xx or 5xx responses per originator |
| Rare User-Agent | At most one exact occurrence across a capture with at least 20 known User-Agents |
| Repeated resource | At least 20 records per originator, target, and exact URI |
| Periodic requests | At least five records per originator, target, and exact URI, with gaps within 100 ms of the initial gap |
| Large request body | At least 1,048,576 observed body bytes in an originator's largest request |
| Distinct URI paths | At least 20 paths per originator and target, ignoring query and fragment text |

The default aggregate window is 60 seconds with inclusive endpoints. Rule thresholds can be changed with the HTTP flags shown by `graph --help`. Host grouping uses the case-folded logged authority with an optional numeric port and trailing dot removed. Resource rules fall back to the responder IP when authority is unavailable. The report records observations, source IPs, supporting line references, thresholds, and possible benign explanations. Results can reflect health checks, shared proxies, outages, crawlers, or expected uploads.

The optional `http` section extends schema v1. It includes frequencies for methods, status codes, User-Agents, domains, exact URIs, and originator IPs, plus UTC minute buckets and request and response body totals. HTTP connections still use the existing `zeek` connection-log format for connection and graph analysis. HTTP body lengths are exact JSON decimal strings for cross-language precision, with `null` for an unavailable value and `"0"` for an observed zero. Body totals include known lengths only. If either total exceeds the unsigned 64-bit range, the engine rejects the report. Zeek observes HTTP metadata where visible, so encryption, capture gaps, proxies, sampling, and incomplete bodies affect coverage. User-Agent rarity is relative to the input capture. Captured fields can contain sensitive or untrusted text.

## SSL/TLS and X.509 forensics

Use `zeek-ssl` to profile an ASCII `ssl.log` and `zeek-x509` to inventory an ASCII `x509.log`. The multi-source flow accepts `ssl` and `x509` alongside connection, DNS, and HTTP logs. Use the same sensor and capture IDs only for files from the same capture.

```sh
./build/graph analyze --format zeek-ssl --input tests/fixtures/tls/ssl.tsv --output /tmp/tls.json
./build/graph analyze --format zeek-x509 --input tests/fixtures/tls/x509.tsv --output /tmp/certificates.txt
./build/graph correlate \
  --source ssl sensor-a capture-1 tests/fixtures/tls/ssl.tsv \
  --source x509 sensor-a capture-1 tests/fixtures/tls/x509.tsv \
  --source conn sensor-a capture-1 tests/fixtures/tls/conn.tsv \
  --source dns sensor-a capture-1 tests/fixtures/correlation/dns.tsv \
  --output /tmp/tls-correlation.json
```

The importers read `#fields` and preserve the logged timestamps, normalized UTC, UIDs where present, and one-based physical line references. The report identifies each source by SHA-256 and snapshot ID. Missing establishment and resumption values remain unknown. Certificate dates accept Zeek epoch seconds or ISO timestamps ending in `Z`. The optional schema-v1 `tls` and `certificates` sections retain logged versions, ciphers, server names, endpoint activity, certificate identities, key metadata, and SANs. JA3 and JA4 values come from supplied log columns. [Zeek SSL fields](https://docs.zeek.org/en/current/scripts/base/protocols/ssl/files.zeek.html) · [Zeek X.509 fields](https://docs.zeek.org/en/current/scripts/base/files/x509/main.zeek.html)

TLS sessions join to connections by a scoped UID and compatible available endpoint information. Server and client certificate chains use logged file IDs (`cert_chain_fuids` to `id` or `fuid`) or logged hex fingerprints (`cert_chain_fps` to `fingerprint`). Matching uses the same sensor and capture, and fingerprint matching normalizes hex case and colon separators. Conflicting or duplicated candidates are ambiguous. Validity checks use a uniquely linked **server leaf** and the observed session timestamp. A DNS association retains its inferred or ambiguous confidence when shown next to a TLS session.

| Indicator | Default and CLI override |
| --- | --- |
| Deprecated version | Below TLS 1.2, `--tls-min-version 12` |
| Validity mismatch | Outside the inclusive certificate dates at session time, `--tls-validity-grace 0` seconds |
| Reported validation failures | At least 1 per scoped client in the window, `--tls-validation-failures 1` |
| Certificate reuse | At least 5 distinct logged server names in one scope, `--tls-reuse-names 5` |
| Repeated unsuccessful sessions | At least 5 explicit failures per scoped client in the window, `--tls-failed-sessions 5` |
| Rare logged JA3 or JA4 | At most 1 occurrence with at least 20 observations for the algorithm and scope, `--tls-rare-occurrences 1 --tls-baseline 20` |

`--tls-window 60` sets the inclusive window for failure counts. The default in a multi-source run follows `--window` unless overridden. Reuse and rarity use the supplied capture, and the certificate inventory presents the certificate's logged validity period even when no session can be linked. Certificate reuse can reflect shared hosting or a multi-SAN certificate. A self-signed certificate and missing SNI are observations. Reported validation describes the sensor's trust result.

TLS 1.3 can hide the certificate from passive capture. ECH can hide the inner server name, session resumption or incomplete captures can omit handshake data, and an intercepting proxy can present its own certificate. The module reasons from logged metadata. It performs no payload decryption, independent certificate trust checks, or network lookups. [Zeek SSL log guide](https://docs.zeek.org/en/current/reference/logs/ssl.html)

### TLS profiling benchmark

```sh
cmake -S . -B build/tls-release -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
cmake --build build/tls-release --target tls_benchmark --parallel 4
./build/tls-release/tls_benchmark --sessions 10000
./build/tls-release/tls_benchmark --sessions 100000
```

The deterministic benchmark profiles already-loaded sessions against 100 certificates. It verifies one certificate link per session and times sorting, indexing, matching, and indicator evaluation. Parsing, snapshot capture, and report serialization are outside the timed interval.

## Multi-source evidence correlation

Use `correlate` to combine two to nine Zeek ASCII TSV sources (connection, DNS, HTTP, TLS, or X.509). Each source has its own capture snapshot and uses the explicit **sensor ID** and **capture ID** supplied on the command line. Give files from the same sensor and capture identical IDs. IDs are case-sensitive and accept ASCII letters, digits, periods, hyphens, and underscores.

```sh
./build/graph correlate \
  --source conn sensor-a capture-1 tests/fixtures/correlation/conn-a.tsv \
  --source dns  sensor-a capture-1 tests/fixtures/correlation/dns.tsv \
  --source http sensor-a capture-1 tests/fixtures/correlation/http.tsv \
  --window 20 --port-threshold 2 --output /tmp/correlation.json
```

Use `.txt` for a chronological text report. `--window` defaults to 60 seconds and also configures the connection-log port-scan window. DNS and HTTP indicators use their single-source default rules within each file. Valid header-only files produce a warning and retain their own snapshot metadata. Malformed records stop the investigation with line context. The CLI enforces 32 MiB per file, 64 MiB combined, and 100,000 imported data rows. Originals are read through independent snapshots.

| Confidence | Evidence used |
| --- | --- |
| Exact | One compatible connection with the same Zeek UID in the same sensor and capture. Direction, addresses, ports, and transport are checked where present. Several protocol rows can reference one connection. |
| Inferred | The same scoped client subsequently connects to a logged DNS answer IP while its positive TTL and the UTC window are in effect. The engine estimates response time from query time plus logged RTT when available. |
| Ambiguous | Conflicting or multiply compatible UIDs, multiple eligible DNS observations, or a directed endpoint pair within the UTC window. A time-window lookup remains ambiguous even when it returns one candidate. |
| Unmatched | A DNS or HTTP record with neither a scoped UID candidate nor a directed endpoint-time candidate. The JSON also lists connection rows without exact or inferred support. |

Hashes establish the captured bytes for each supplied source. Scope labels are investigator assertions and are not authenticated by the hash. The source index and physical line locate a record in the corresponding original. The optional schema-v1 `correlation` block contains the manifest, events, links and confidence counts, typed evidence graph, warnings, and finding context. Actual UTC timestamps are sorted at nanosecond precision, with source order, line, and type as deterministic tie-breakers. Correlation entries share their anchor time. The engine retains at most eight candidate references per relationship and reports the full candidate count. Graph projections show up to 16 address nodes per DNS response; the event retains the logged answer list. Sources with repeated bytes and scoped duplicate connection UIDs are reported without deduplicating the evidence.

Clock drift, proxying, shared resolver answers, and missing data affect attribution. When RTT is missing, the observed query time is a proxy for response time. The engine requires the DNS observation and later connection to share the same client and capture scope, and it does not substitute a resolver address for the client. Graph edges describe observed or supported relationships. A sequence of edges does not establish an attack path. [Zeek UID field and log pivots](https://docs.zeek.org/en/current/tutorial/logs.html) · [Zeek DNS fields](https://docs.zeek.org/en/current/scripts/base/protocols/dns/main.zeek.html)

### Correlation benchmark

```sh
cmake -S . -B build/correlation-release -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
cmake --build build/correlation-release --target correlation_benchmark --parallel 4
./build/correlation-release/correlation_benchmark --groups 2000
./build/correlation-release/correlation_benchmark --groups 20000
```

Each group contains five deterministic in-memory observations. The benchmark verifies exact and inferred counts and measures correlation only. Evidence capture, parsing, behavioral rules, graph export, and report serialization are outside the measured interval.

## Local web dashboard

The React dashboard in `web/` displays the demo exports, runs local CSV or Zeek investigations through the existing C++ CLI, and saves investigation results to a searchable local history. See the [dashboard guide](web/README.md) for setup, verification, privacy, storage, and backup instructions.

## Performance benchmarks

Build the opt-in benchmark in Release mode. Run each size in a separate process so its peak memory reading belongs to that dataset.

```sh
cmake -S . -B build/benchmark -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF
cmake --build build/benchmark --target traffic_benchmark --parallel 2

for records in 10000 100000; do
  build/benchmark/traffic_benchmark --records "$records"
done
```

Check memory and disk headroom from the smaller runs before trying a million records. Run on an idle machine and repeat each size for more stable comparisons.

```sh
build/benchmark/traffic_benchmark --records 1000000
```

| Option | Default | What it controls |
| --- | ---: | --- |
| `--records` | 10,000 | Number of CSV records, including the scan-pattern rows |
| `--hosts` | 256 | Number of distinct IPv4 addresses |
| `--ports` | 32 | Number of distinct destination ports |
| `--scan-patterns` | 20 | Number of five-port sequences on distinct directed host pairs, or `0` for background traffic only |
| `--scan-mode` | `mixed` | `fast` uses one-second intervals, `slow` uses 75-second intervals, and `mixed` alternates starting with fast |
| `--seed` | 37 | Unsigned 32-bit random seed |

```sh
build/benchmark/traffic_benchmark --records 100000 --hosts 512 --ports 64 \
  --scan-patterns 32 --scan-mode fast --seed 37
```

The generator requires at least two hosts and one port. Each scan pattern needs a distinct directed host pair and at least five configured ports. The dataset needs at least `max(hosts, ports) + 5 * scan-patterns` records to cover all requested hosts and ports and include all patterns. Sparse initial records guarantee those cardinalities. Background traffic favors popular services and a subset of destination hosts, with varied transfer sizes and a stable service port per directed pair. A quarter of the hosts (rounded down) have no synthetic location. Generated timestamps use UTC. The printed CSV SHA-256 identifies the generated dataset.

### What the measurements include

- The benchmark times evidence capture and hashing, CSV parsing from the snapshot, graph construction through `NetworkAnalyzer::addConnection`, port-scan detection, GIS aggregation, and each report writer. Graph construction includes protocol normalization and retention of connection records. Each report independently recomputes statistics and geographic summaries.
- CSV generation, location setup, and temporary-file cleanup are outside the timed stages. Report timing includes writing the files through the OS cache. The total is the sum of measured stages. Throughput divides input records by elapsed time, including for phases that output aggregated results.
- Peak RSS is the process-wide high-water mark so far, including setup. It is reported in MiB from `getrusage` on macOS and Linux, or as `unavailable` if no reading is available. An unchanged RSS value between rows can reflect an earlier stage's peak.
- Synthetic CSV, snapshots, and reports use private temporary storage and are cleaned up on normal exit. Benchmark runs never open the repository's original evidence. This workload measures CSV and GIS aggregation. It leaves Zeek performance, GeoJSON export, and higher host or port cardinalities for separate measurements.

### Initial reference result

Median of three Release runs per size on an Apple M4 Max with 48 GB RAM, macOS 15.7.9, Apple Clang 17, and OpenSSL 4.1.0. All runs used the default workload settings except `--records`.

| Stage | 10,000 | 100,000 | 1,000,000 |
| --- | ---: | ---: | ---: |
| Evidence snapshot (s) | 0.0013 | 0.0051 | 0.0305 |
| CSV parsing (s) | 0.0058 | 0.0532 | 0.5303 |
| Graph construction (s) | 0.0043 | 0.0463 | 0.5381 |
| Port-scan detection (s) | 0.0138 | 0.1306 | 1.3211 |
| GIS aggregation (s) | 0.0024 | 0.0206 | 0.2104 |
| Text report (s) | 0.0040 | 0.0306 | 0.2870 |
| JSON report (s) | 0.0074 | 0.0451 | 0.3233 |
| Total measured stages (s) | 0.0399 | 0.3325 | 3.2293 |
| Total throughput (records/s) | 250,524 | 300,785 | 309,662 |
| Peak RSS (MiB) | 15.78 | 76.73 | 542.23 |

Each row is an independent median. The fixed workload reached about 36,000 geographic pairs at a million rows. Higher host counts and denser bursts warrant separate measurements.

### Detector profile and optimization

Three instrumented runs of the original detector on the 1,000,000-record workload attributed median times of 1,008 ms to timestamp conversion, 265 ms to the rest of grouping, 6 ms to sorting, and 41 ms to window processing. A separate instrumented run measured about 862 ms inside `mktime`. The allocation hooks observed roughly 303,000 allocations in parsing and grouping and 1,000,000 in sorting and window processing. The measured allocation calls took about 32 ms across those phases, overlapping the phase times. These figures include instrumentation overhead. The benchmark comparisons use uninstrumented binaries.

These measurements predate the UTC timestamp policy. At the time, the detector parsed canonical timestamps directly and used `mktime` for conversion. Hash grouping avoids copying host identifiers and timestamps for each record. Alerts are sorted by directed host pair. The sliding window tracks port frequencies, so each event enters and leaves the window at most once after sorting. CSV fields are views over the current line and numeric conversions use `from_chars`. Graph construction can take ownership of the first reader batch, while each subsequent batch appends its records in order.

#### Before and after

Five alternating Release runs per version and size on the same Apple M4 Max setup described above. Build settings and workload parameters matched, and all corresponding CSV SHA-256 digests matched. The total times are medians with min–max ranges in parentheses. Throughput and cumulative peak RSS are medians.

| Records | Total before (s) | Total after (s) | Time reduction | Records/s before → after | Peak RSS MiB before → after |
| --- | ---: | ---: | ---: | ---: | ---: |
| 10,000 | 0.0364 (0.0362–0.0374) | 0.0291 (0.0286–0.0359) | 20.1% | 274,446 → 343,375 | 13.16 → 9.36 |
| 100,000 | 0.3310 (0.3291–0.3417) | 0.2580 (0.2535–0.2588) | 22.0% | 302,129 → 387,528 | 76.92 → 56.02 |
| 1,000,000 | 3.3022 (3.2658–3.3404) | 2.4941 (2.4678–2.5466) | 24.5% | 302,828 → 400,940 | 537.48 → 363.69 |

| Stage | Before → after at 1,000,000 (s) | Time reduction |
| --- | ---: | ---: |
| CSV parsing | 0.5480 → 0.2155 | 60.7% |
| Graph construction | 0.5485 → 0.4124 | 24.8% |
| Port-scan detection | 1.3206 → 1.0006 | 24.2% |

The workload retains one million parsed records in memory. The detector sorts within each host pair, and graph insertion checks the shorter adjacency list for duplicates. Text and JSON writers aggregate independently. Host counts, event density, and report aggregation are useful variables for follow-up benchmarks.
