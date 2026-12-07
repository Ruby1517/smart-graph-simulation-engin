# Smart Graph dashboard

This dashboard reads C++ investigation exports and can run the C++ engine through a same-origin service built into Vite. Development and preview bind to `127.0.0.1`. The dashboard uses no external tile service, CDN, or analysis API.

## Run locally

Build the C++ CLI from the repository root, then start the dashboard with Node 24 and npm. The `.nvmrc` selects Node 24 when using nvm. History uses Node's bundled SQLite module, which may emit an experimental-feature warning on Node 24.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build --target graph --parallel 2
cd web
nvm use    # if you use nvm
npm ci
npm run dev
```

Open the loopback address printed by Vite. Choose **New Investigation**, select a CSV or ASCII Zeek log, set the format, distinct-port threshold and time window, then select **Start analysis**. When analysis finishes, **View results** opens its overview. **Open demo** returns to the bundled dataset. **Refresh data** reloads the active report without changing the current page.

The service uses `../build/graph` by default, relative to `web/`. To use another trusted build, launch Vite with `GRAPH_BINARY=/absolute/path/to/graph npm run dev`. A missing or incompatible engine produces an error after submission, while demo viewing remains available.

```sh
npm run typecheck
npm test
npm run test:backend
npm run test:chrome   # requires Google Chrome
npm run build
npm run preview
```

The backend and Chrome tests use the built C++ executable, temporary loopback servers, and disposable archives. The headless Chrome test restarts the dashboard with an unavailable engine and checks search, byte-for-byte export recovery, quota and corruption messages, and confirmed deletion. Production assets are in `web/dist`. Use `npm run preview` from this checkout to run investigations against the production bundle. Serving `dist` alone supports the static demo. Rebuild after refreshing the demo files.

## Investigation results

The service streams the selected file into a private temporary directory, captures its SHA-256, then starts the fixed `graph analyze` command with a validated argument array. It checks the completed report's digest and snapshot size against the received bytes. The original file is never passed as a browser-supplied filesystem path.

- Overview shows exact totals, up to 12 protocols, the top eight destination ports, and the first five alerts. The network graph uses up to 40 source IPs plus the endpoints from those five alerts.
- **Security Alerts** loads pages of 25 findings from the service. **Investigation Reports** streams the full engine JSON to a download without loading it through React.
- The current CLI supplies unknown geography for individual evidence files. The live GeoJSON result contains empty feature collections. Switch to the bundled demo to see its explicitly synthetic map.
- The engine uses UTC instants for detection and treats timezone-less CSV as UTC. For local wall-clock CSV, include the correct numeric offset per row. Zeek timestamps are decimal Unix seconds. The dashboard shows normalized UTC and the original values on new reports. Older exports display their original observation strings.

## DNS investigation

In **New Investigation**, choose **Zeek dns.log (ASCII)** and upload a TSV DNS log. Set the aggregate UTC window in the form. The dashboard uses the engine defaults for other thresholds. For threshold overrides, use the [DNS command-line options](../README.md#dns-forensics).

**DNS Investigation** shows originator counts, response-code distribution, a paged UTC timeline, and explanatory findings with source line references. Filter by a case-insensitive domain substring. A domain filter narrows the timeline, counts, and domain-scoped findings. Clear it to see host-wide findings such as query rate. The timeline previews up to five answers and TTLs per observation. Download the complete JSON from **Investigation Reports**. To reopen a saved DNS investigation, choose **Open report** in History, then **DNS Investigation**. The archive preserves the original report and evidence digests.

## Local investigation history

After opening a completed investigation, select **Save to history**. Open **History** to search by source filename, IP address, or UTC date (`YYYY-MM-DD`). Search includes addresses present in source counts, alerts, and geographic exports. Select **Open report** to reopen the saved result after a restart. **Delete** requires a second confirmation and removes the archive entry.

A versioned SQLite database stores the original engine JSON bytes, the GeoJSON response, evidence digests and filenames, timestamps, and searchable metadata. SQLite transactions enforce quotas and save each report with its index and checksums as a single atomic write. It verifies the report and GeoJSON checksums when reopening an entry. Those checks detect accidental corruption. Anyone with write access to the database could replace both the data and its checksums. Uploads and engine snapshots remain temporary. An archive helps reproduce what was reported, and the original evidence is needed to verify or reanalyze the capture.

| Platform | Default history database |
| --- | --- |
| macOS | `~/Library/Application Support/smart-graph/history/history.sqlite` |
| Linux | `$XDG_DATA_HOME/smart-graph/history/history.sqlite` or `~/.local/share/smart-graph/history/history.sqlite` |

Set `GRAPH_HISTORY_DIR` to an absolute path outside directories served by the dashboard to use a different private directory, for example `GRAPH_HISTORY_DIR="$(mktemp -d)" npm run dev` for a disposable session. The service creates a user-owned directory with mode `0700` and database with mode `0600`. Saved entries remain until deleted. The archive accepts up to 30 entries and 128 MiB of stored result payloads. SQLite adds bounded storage overhead, including a temporary rollback journal. When the archive fills, delete entries before saving more.

Saved reports contain sensitive findings, IP addresses, filenames, and evidence metadata. The database relies on local filesystem permissions. Use **Delete** in History for individual results. To clear all history, stop every dashboard process using the directory, then move the directory out of the configured location. To back up or restore, stop all dashboard processes before copying the entire directory, including any SQLite sidecars, and preserve its private ownership and permissions. A file copy while a save or deletion is in progress can miss journal data. Backups contain archived results only and require separate handling for the original evidence. Deleting an entry does not remove exported copies, backups, or filesystem snapshots.

## Local security and limits

Run Vite only on loopback from a trusted checkout. Use the printed `127.0.0.1` URL. Keep the dashboard off public or shared networks, reverse proxies, and tunnels. The API checks the socket address, Host, Origin, and browser fetch metadata. It has no account system, so local processes able to connect are within the trust boundary.

Uploads are limited to 32 MiB and 15 seconds. The service accepts one active job, gives the engine 30 seconds, and caps each report at 32 MiB. A report that exceeds that limit is rejected after the engine writes it. The service retains up to three live jobs for 30 minutes or until restart, removes the uploaded copy after processing, and cleans temporary files on normal shutdown. An abrupt termination can leave private files in the system temporary directory. Use the CLI for larger investigations. Keep sensitive inputs and reports out of `web/public`, Git, and shared bundles.

## Refresh from the CLI

The bundled data comes from the repository's synthetic CSV and Zeek samples. From the repository root, build the engine and run the demo into a new temporary directory. Copy the three files from that same run.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build --target graph --parallel 2

demo_dir=$(mktemp -d)
./build/graph demo --output-dir "$demo_dir"
cp "$demo_dir/investigation_report.json" \
   "$demo_dir/network_locations.geojson" \
   "$demo_dir/network_communications.geojson" \
   web/public/data/
```

For a single-file analysis, generate a JSON report and copy it as `web/public/data/investigation_report.json`. A report with unknown geography shows an empty map state and ignores the demo GeoJSON. To return to the demo, refresh all three files together. The files under `public/data` are served as static assets and are part of the production build. Keep private exports in a local checkout and out of commits or deployed bundles.

## Data and interface

- `src/data.ts` validates investigation JSON schema v1, derives relationships from existing fields, and checks GeoJSON communications against the report's directed pair totals. Reports beyond JavaScript's safe integer range are rejected to preserve counter accuracy.
- `src/App.tsx` handles navigation and loading, error, and refresh states. `Overview.tsx` and `Reports.tsx` render traffic, alerts, and evidence provenance.
- `NetworkGraph.tsx` renders Cytoscape relationships from geographically located traffic pairs. Dashed links indicate alert-only relationships. The report does not include every communication edge, so the graph represents only the relationships available in the export.
- `GisMap.tsx` loads MapLibre on demand. The world basemap is the bundled Natural Earth land outline from [world-atlas](https://github.com/topojson/world-atlas). The displayed IP coordinates are synthetic. The exported feature lists remain available if the browser cannot render WebGL.
- `src/dashboard.test.tsx` covers schema validation, evidence metadata, graph derivation, mixed data, load errors, and empty alerts. The dashboard does not modify the CMake or CTest workflow.
- `src/Investigation.tsx` and `src/investigationApi.ts` handle file selection, status polling, and bounded result views. `server/investigations.mjs` handles the loopback API and engine process. Their tests cover request contracts, evidence matching, pagination, unsafe requests, and engine failures.
- `server/history.mjs` owns the versioned SQLite archive, quota checks, and integrity verification. `src/History.tsx` manages lookup, reopening, and confirmed deletion.
