import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createServer, request } from 'node:http'
import { after, before, test } from 'node:test'
import { mkdtemp, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { tmpdir } from 'node:os'
import { setTimeout as delay } from 'node:timers/promises'
import { createInvestigationService } from './investigations.mjs'

const csvPath = new URL('../../data/network_traffic.csv', import.meta.url)
const zeekPath = new URL('../../data/sample_conn.log', import.meta.url)
const csv = await readFile(csvPath)
const zeek = await readFile(zeekPath)
let server, root

async function listen(options) {
  const service = createInvestigationService(options)
  const api = createServer((req, res) => service.handle(req, res, () => {
    res.writeHead(404).end()
  }))
  api.on('close', service.close)
  await new Promise(resolve => api.listen(0, '127.0.0.1', resolve))
  return { server: api, root: `http://127.0.0.1:${api.address().port}/api/investigations` }
}

before(async () => { ({ server, root } = await listen()) })
after(async () => { await new Promise(resolve => server.close(resolve)) })

const parameters = options => new URLSearchParams({
  format: 'csv', filename: 'evidence.csv', threshold: '5', window: '60', ...options,
})

function submit(body, options, api = root, headers) {
  return fetch(`${api}?${parameters(options)}`, {
    method: 'POST', body, headers: { 'Content-Type': 'application/octet-stream', ...headers },
    signal: AbortSignal.timeout(5000),
  })
}

async function finish(response, api = root) {
  assert.equal(response.status, 202, await response.clone().text())
  const { id } = await response.json()
  for (let i = 0; i < 250; i++) {
    const job = await (await fetch(`${api}/${id}`)).json()
    if (job.status !== 'running') return job
    await delay(20)
  }
  assert.fail('Engine did not finish')
}

test('runs the real engine for CSV and Zeek and verifies evidence provenance', async () => {
  for (const fixture of [
    { body: csv, filename: 'evidence sample.csv', format: 'csv', records: 10, bytes: 9024 },
    { body: zeek, filename: 'conn.log', format: 'zeek', records: 5, bytes: 320 },
  ]) {
    const job = await finish(await submit(fixture.body, { filename: fixture.filename, format: fixture.format }))
    assert.equal(job.status, 'complete', job.error)
    const { report, counts } = await (await fetch(`${root}/${job.id}/summary`)).json()
    assert.equal(report.traffic.total_records, fixture.records)
    assert.equal(report.traffic.total_bytes, fixture.bytes)
    assert.deepEqual(report.analysis_settings, { port_threshold: 5, window_seconds: 60 })
    assert.equal(counts.alerts, 1)
    assert.equal(report.timestamp_policy.detection_timezone, 'UTC')
    assert.match(report.port_scan_alerts[0].first_seen_utc, /Z$/)
    assert.equal(report.evidence.sources[0].sha256, createHash('sha256').update(fixture.body).digest('hex'))
    assert.equal(report.evidence.sources[0].snapshot.size_bytes, fixture.body.length)
    assert.equal(report.evidence.sources[0].filename, 'input/' + fixture.filename)
    const geography = await (await fetch(`${root}/${job.id}/geojson`)).json()
    assert.deepEqual(geography, {
      status: 'unknown',
      points: { type: 'FeatureCollection', features: [] },
      lines: { type: 'FeatureCollection', features: [] },
    })
    const attachment = await fetch(`${root}/${job.id}/report`)
    assert.match(attachment.headers.get('content-disposition'), /^attachment/)
    assert.equal((await attachment.json()).traffic.total_bytes, fixture.bytes)
  }
  assert.deepEqual(await readFile(csvPath), csv)
  assert.deepEqual(await readFile(zeekPath), zeek)
})

test('limits overview data and pages real alert results', async () => {
  const header = csv.toString().split('\n')[0]
  const rows = []
  for (let n = 1; n <= 42; n++) {
    rows.push(`2026-01-01 00:00:00,10.0.0.${n},10.0.1.1,12345,443,TCP,1`)
  }
  const job = await finish(await submit([header, ...rows, ''].join('\n'), { threshold: '1' }))
  assert.equal(job.status, 'complete', job.error)
  const { report, counts } = await (await fetch(`${root}/${job.id}/summary`)).json()
  assert.equal(counts.alerts, 42)
  assert.equal(counts.sourceIps, 42)
  assert.equal(report.port_scan_alerts.length, 5)
  assert.equal(Object.keys(report.traffic.source_ip_counts).length, 40)
  const first = await (await fetch(`${root}/${job.id}/alerts`)).json()
  const second = await (await fetch(`${root}/${job.id}/alerts?offset=25`)).json()
  assert.equal(first.items.length, 25)
  assert.equal(second.items.length, 17)
  assert.equal(second.total, 42)
  assert.equal((await fetch(`${root}/${job.id}/alerts?offset=-1`)).status, 400)
})

test('rejects arbitrary paths, settings, foreign origins and DNS rebinding hosts', async () => {
  for (const options of [
    { filename: '../original.csv' }, { filename: '/tmp/guest.csv' },
    { filename: 'a\\b.csv' }, { format: 'pcap' }, { threshold: '65537' },
    { window: '0' }, { threshold: '$(hostname)' },
  ]) assert.equal((await submit(csv, options)).status, 400)
  assert.equal((await submit(csv, {}, root, { Origin: 'https://example.test' })).status, 403)
  assert.equal((await submit(csv, {}, root, { 'Sec-Fetch-Site': 'cross-site' })).status, 403)
  const status = await new Promise((resolve, reject) => {
    request(root, { headers: { Host: 'attacker.test' } }, res => {
      res.resume()
      resolve(res.statusCode)
    }).on('error', reject).end()
  })
  assert.equal(status, 403)
})

test('reports malformed input, expired jobs and oversized uploads', async () => {
  const failed = await finish(await submit('invalid CSV'))
  assert.equal(failed.status, 'failed')
  assert.match(failed.error, /CSV/)
  assert.equal((await fetch(`${root}/${failed.id}/summary`)).status, 409)

  const limited = await listen({ maxBytes: 700, jobLifetimeMs: 50 })
  try {
    assert.equal((await submit(csv, {}, limited.root)).status, 413)
    const stream = new ReadableStream({
      start(controller) { controller.enqueue(new Uint8Array(800)); controller.close() },
    })
    assert.equal((await fetch(`${limited.root}?${parameters()}`, {
      method: 'POST', body: stream, duplex: 'half',
      headers: { 'Content-Type': 'application/octet-stream' },
    })).status, 413)
    const done = await finish(await submit(zeek, { format: 'zeek' }, limited.root), limited.root)
    assert.equal(done.status, 'complete', done.error)
    await delay(100)
    assert.equal((await fetch(`${limited.root}/${done.id}`)).status, 404)
  } finally {
    await new Promise(resolve => limited.server.close(resolve))
  }
})

test('serializes engine work and interrupts a timed-out process', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'graph-test-engine-'))
  const binary = join(directory, 'slow-engine')
  await writeFile(binary, '#!/usr/bin/env node\nsetTimeout(() => {}, 5000)\n', { mode: 0o700 })
  const slow = await listen({ binary, engineTimeoutMs: 400 })
  try {
    const first = await submit(csv, {}, slow.root)
    assert.equal(first.status, 202)
    assert.equal((await submit(csv, {}, slow.root)).status, 409)
    const job = await finish(first, slow.root)
    assert.equal(job.status, 'failed')
    assert.match(job.error, /time limit/)
  } finally {
    await new Promise(resolve => slow.server.close(resolve))
    await rm(directory, { recursive: true, force: true })
  }
})

test('closes an incomplete upload after its wall-clock deadline', async () => {
  const limited = await listen({ uploadTimeoutMs: 50 })
  try {
    const status = await new Promise((resolve, reject) => {
      const upload = request(`${limited.root}?${parameters()}`, {
        method: 'POST', headers: { 'Content-Type': 'application/octet-stream' },
      }, res => {
        res.resume()
        res.on('end', () => resolve(res.statusCode))
      })
      upload.on('error', reject)
      upload.setTimeout(2000, () => upload.destroy(new Error('No upload timeout response')))
      upload.write(csv.subarray(0, 20))
    })
    assert.equal(status, 408)
  } finally {
    await new Promise(resolve => limited.server.close(resolve))
  }
})

const historyUrl = (api, suffix = '') => api.replace(/investigations$/, 'history') + suffix

async function archiveJob(api, options) {
  const job = await finish(await submit(csv, options, api), api)
  assert.equal(job.status, 'complete', job.error)
  assert.equal((await fetch(historyUrl(api, `/${job.id}`), { method: 'POST' })).status, 201)
  return job.id
}

async function historyTest(t, options = {}) {
  const directory = await mkdtemp(join(tmpdir(), 'graph-history-test-'))
  const services = []
  const start = async overrides => {
    const service = await listen({ historyDirectory: directory, ...options, ...overrides })
    services.push(service)
    return service
  }
  t.after(async () => {
    for (const service of services) {
      if (service.server.listening) await new Promise(resolve => service.server.close(resolve))
    }
    await rm(directory, { recursive: true, force: true })
  })
  return { directory, start }
}

test('saves explicitly, searches, and reopens the exact export after a service restart', async t => {
  const { directory, start } = await historyTest(t)
  const live = await start()
  const job = await finish(await submit(csv, { filename: 'Forensic sample.csv' }, live.root), live.root)
  assert.equal(job.status, 'complete', job.error)
  assert.deepEqual((await (await fetch(historyUrl(live.root))).json()).entries, [])
  const report = await (await fetch(`${live.root}/${job.id}/report`)).bytes()
  const geography = await (await fetch(`${live.root}/${job.id}/geojson`)).json()
  const save = () => fetch(historyUrl(live.root, `/${job.id}`), { method: 'POST' })
  assert.equal((await save()).status, 201)
  assert.equal((await save()).status, 200)
  assert.equal((await stat(join(directory, 'history.sqlite'))).mode & 0o777, 0o600)
  await new Promise(resolve => live.server.close(resolve))

  const rebuilt = await start({ binary: '/missing-engine-for-reopen-test' })
  const query = async q => (await (await fetch(historyUrl(rebuilt.root, '?' + new URLSearchParams({ q })))).json())
  const list = await query('FORENSIC SAMPLE')
  assert.equal(list.entries.length, 1)
  const [entry] = list.entries
  assert.equal(entry.id, job.id)
  assert.equal(entry.sources[0].sha256, createHash('sha256').update(csv).digest('hex'))
  assert.equal(entry.records, 10)
  assert.equal((await query('192.168.1.20')).entries[0].id, job.id)
  assert.equal((await query(entry.createdAt.slice(0, 10))).entries[0].id, job.id)
  assert.deepEqual((await query("' OR 1=1 --")).entries, [])
  assert.equal((await fetch(`${rebuilt.root}/${job.id}/summary`)).status, 404)
  const archived = historyUrl(rebuilt.root, `/${job.id}`)
  assert.deepEqual(await (await fetch(archived + '/report')).bytes(), report)
  assert.equal((await (await fetch(archived + '/summary')).json()).report.traffic.total_bytes, 9024)
  assert.equal((await (await fetch(archived + '/alerts')).json()).total, 1)
  assert.deepEqual(await (await fetch(archived + '/geojson')).json(), geography)
  assert.equal((await fetch(archived, { method: 'DELETE' })).status, 200)
  assert.equal((await fetch(archived + '/report')).status, 404)
  assert.deepEqual(await readFile(csvPath), csv)
})

test('enforces entry and payload quotas and frees credit on deletion', async t => {
  const archive = await historyTest(t, { historyMaxEntries: 1 })
  const service = await archive.start()
  const first = await archiveJob(service.root)
  const second = await finish(await submit(csv, {}, service.root), service.root)
  assert.equal(second.status, 'complete')
  const saveSecond = () => fetch(historyUrl(service.root, `/${second.id}`), { method: 'POST' })
  assert.equal((await saveSecond()).status, 507)
  assert.equal((await fetch(historyUrl(service.root, `/${first}`), { method: 'DELETE' })).status, 200)
  assert.equal((await saveSecond()).status, 201)

  const tiny = await historyTest(t, { historyMaxBytes: 1 })
  const tinyService = await tiny.start()
  const job = await finish(await submit(csv, {}, tinyService.root), tinyService.root)
  assert.equal((await fetch(historyUrl(tinyService.root, `/${job.id}`), { method: 'POST' })).status, 507)
})

test('detects corrupt archived bytes while keeping other reports and deletion available', async t => {
  const archive = await historyTest(t)
  const live = await archive.start()
  const damaged = await archiveJob(live.root, { filename: 'damaged.csv' })
  const healthy = await archiveJob(live.root, { filename: 'healthy.csv' })
  await new Promise(resolve => live.server.close(resolve))
  const db = new DatabaseSync(join(archive.directory, 'history.sqlite'))
  db.prepare('UPDATE investigations SET report = ? WHERE id = ?').run(Buffer.from('{}'), damaged)
  db.prepare('UPDATE investigations SET created_at = ? WHERE id = ?').run('unreadable', damaged)
  db.close()

  const restarted = await archive.start()
  const { entries } = await (await fetch(historyUrl(restarted.root))).json()
  assert.deepEqual(entries.find(entry => entry.id === damaged), { id: damaged, corrupt: true })
  assert.equal(entries.find(entry => entry.id === healthy).corrupt, false)
  const bad = historyUrl(restarted.root, `/${damaged}`)
  const result = await fetch(bad + '/summary')
  assert.equal(result.status, 422)
  assert.match((await result.json()).error, /corrupt/)
  assert.equal((await fetch(historyUrl(restarted.root, `/${healthy}/report`))).status, 200)
  assert.equal((await fetch(bad, { method: 'DELETE' })).status, 200)
  assert.equal((await fetch(historyUrl(restarted.root, '/%2e%2e%2fhistory.sqlite'), { method: 'DELETE' })).status, 404)
})

test('rejects an unsafe archive file and applies loopback origin controls to history', async t => {
  const archive = await historyTest(t)
  const sentinel = join(archive.directory, 'untouched')
  await writeFile(sentinel, 'private contents', { mode: 0o600 })
  await symlink(sentinel, join(archive.directory, 'history.sqlite'))
  const service = await archive.start()
  assert.equal((await fetch(historyUrl(service.root))).status, 503)
  assert.equal((await fetch(historyUrl(service.root), { headers: { Origin: 'https://example.test' } })).status, 403)
  assert.equal(await readFile(sentinel, 'utf8'), 'private contents')
})

test('rejects a history directory inside a served root even through a parent symlink', async t => {
  const archive = await historyTest(t)
  const served = await mkdtemp(join(tmpdir(), 'graph-history-served-'))
  t.after(() => rm(served, { recursive: true, force: true }))
  const alias = join(archive.directory, 'alias')
  await symlink(served, alias, 'dir')
  const directory = join(alias, 'history')
  const service = await archive.start({ historyDirectory: directory, servedDirectories: [served] })
  const response = await fetch(historyUrl(service.root))
  assert.equal(response.status, 503)
  assert.match((await response.json()).error, /outside directories served/)
  await assert.rejects(stat(join(directory, 'history.sqlite')), { code: 'ENOENT' })
})

test('serves bounded DNS evidence views and reopens DNS after restarting without the engine', async t => {
  const archive = await historyTest(t)
  const service = await archive.start()
  const fixture = new URL('../../tests/fixtures/dns/synthetic.tsv', import.meta.url)
  const body = await readFile(fixture)
  const params = new URLSearchParams({ filename: 'synthetic-dns.tsv', format: 'zeek-dns', window: '60' })
  const analyze = (evidence, query = params) => fetch(`${service.root}?${query}`, {
    method: 'POST', body: evidence, headers: { 'Content-Type': 'application/octet-stream' },
  })
  const job = await finish(await analyze(body), service.root)
  assert.equal(job.status, 'complete', job.error)
  const path = `${service.root}/${job.id}`
  const reportBytes = await (await fetch(path + '/report')).bytes()
  const report = JSON.parse(Buffer.from(reportBytes))
  assert.equal(report.evidence.sources[0].sha256, createHash('sha256').update(body).digest('hex'))
  assert.equal(report.evidence.sources[0].snapshot.size_bytes, body.length)
  assert.equal(report.dns.domain_counts['check.lab.test'], 70)
  const { report: summary } = await (await fetch(path + '/summary')).json()
  assert.deepEqual(summary.dns, { total_records: 111 })
  const first = await (await fetch(path + '/dns')).json()
  assert.equal(first.finding_total, 6)
  assert.equal(first.observations.length, 20)
  assert.equal(first.observations[0].line, 6)
  const next = await (await fetch(path + '/dns?offset=20')).json()
  assert.notEqual(first.observations.at(-1).line, next.observations[0].line)
  const query = '/dns?q=FILES.CDN.TEST.'
  const filtered = await (await fetch(path + query)).json()
  assert.equal(filtered.total, 2)
  assert.equal(filtered.findings[0].rule, 'low_ttl_answer_rotation')
  assert.deepEqual(filtered.findings[0].lines, [107, 108])
  assert.deepEqual(filtered.hosts, [{ name: '2001:db8::20', records: 2 }])
  assert.deepEqual(filtered.responses, [{ name: 'NOERROR', records: 2 }])
  assert.equal((await fetch(path + '/dns?offset=-1')).status, 400)
  assert.equal((await fetch(path + '/dns?q=a&q=b')).status, 400)
  assert.equal((await (await fetch(path + '/dns?q=unknown.test')).json()).total, 0)
  const invalid = new URLSearchParams(params)
  invalid.set('threshold', '5')
  assert.equal((await analyze(body, invalid)).status, 400)
  const malformed = await readFile(new URL('../../tests/fixtures/dns/malformed.tsv', import.meta.url))
  const failed = await finish(await analyze(malformed), service.root)
  assert.equal(failed.status, 'failed')
  assert.match(failed.error, /line 7/)
  assert.equal((await fetch(historyUrl(service.root, `/${job.id}`), { method: 'POST' })).status, 201)
  await new Promise(resolve => service.server.close(resolve))
  const restarted = await archive.start({ binary: '/missing-engine-for-dns-test' })
  const saved = historyUrl(restarted.root, `/${job.id}`)
  assert.deepEqual(await (await fetch(saved + '/report')).bytes(), reportBytes)
  assert.deepEqual(await (await fetch(saved + query)).json(), filtered)
  const entries = await (await fetch(historyUrl(restarted.root, '?q=2001%3Adb8%3A%3A20'))).json()
  assert.equal(entries.entries[0].records, 111)
  assert.equal(entries.entries[0].alerts, 6)
  assert.deepEqual(await readFile(fixture), body)
})

test('projects HTTP evidence safely and preserves exact report bytes across an archive restart', async t => {
  const archive = await historyTest(t)
  const service = await archive.start()
  const fixture = name => new URL(`../../tests/fixtures/http/${name}.tsv`, import.meta.url)
  const raw = await readFile(fixture('synthetic'))
  const digest = createHash('sha256').update(raw).digest('hex')
  const before = await stat(fixture('synthetic'))
  const analyze = async (body, extra = {}) => {
    const params = new URLSearchParams({ filename: 'http.log', format: 'zeek-http', window: '60', ...extra })
    return fetch(`${service.root}?${params}`, {
      method: 'POST', body, headers: { 'Content-Type': 'application/octet-stream' },
    })
  }
  const job = await finish(await analyze(raw), service.root)
  assert.equal(job.status, 'complete', job.error)
  const path = `${service.root}/${job.id}`
  const first = await (await fetch(path + '/http')).json()
  assert.equal(first.total, 110)
  assert.equal(first.finding_total, 7)
  assert.equal(first.observations.length, 20)
  assert.equal(first.observations[0].uid, 'CHttp001')
  assert.equal(first.minutes.length, 4)
  assert.equal(first.request.zero, 108)
  assert.equal(first.request.missing, 1)
  assert.deepEqual(first.distributions.statuses.find(row => row.name === '503'), { name: '503', records: 10 })
  assert.notEqual(first.observations.at(-1).line,
    (await (await fetch(path + '/http?offset=20')).json()).observations[0].line)
  const query = '/http?domain=FILES.EXAMPLE.TEST&uri=%2Fupload'
  const filtered = await (await fetch(path + query)).json()
  assert.equal(filtered.total, 1)
  assert.equal(filtered.findings[0].rule, 'large_request_body')
  assert.deepEqual(filtered.findings[0].lines, [115])
  assert.equal(filtered.observations[0].user_agent, '<strong data-evidence="sample">Recorded agent</strong>')
  assert.equal(filtered.observations[0].referrer, 'javascript:void(0)')
  assert.deepEqual(filtered.observations[0].request_mime_types, ['application/octet-stream', 'text/plain'])
  assert.deepEqual(filtered.request, { bytes: '2097152', known: 1, zero: 0, missing: 0 })
  assert.deepEqual(filtered.response, { bytes: '0', known: 1, zero: 1, missing: 0 })
  assert.equal((await fetch(path + '/http?offset=-1')).status, 400)
  assert.equal((await fetch(path + '/http?uri=a&uri=b')).status, 400)
  assert.equal((await fetch(path + '/http', { headers: { 'Sec-Fetch-Site': 'cross-site' } })).status, 403)
  assert.equal((await fetch(path + '/dns')).status, 404)
  assert.equal((await analyze(raw, { threshold: '5' })).status, 400)
  const { report: summary } = await (await fetch(path + '/summary')).json()
  assert.deepEqual(summary.http, { total_records: 110 })
  const bytes = await (await fetch(path + '/report')).bytes()
  const report = JSON.parse(Buffer.from(bytes))
  assert.equal(report.evidence.sources[0].sha256, digest)
  assert.equal(report.evidence.sources[0].snapshot.size_bytes, raw.length)
  assert.equal((await fetch(historyUrl(service.root, `/${job.id}`), { method: 'POST' })).status, 201)

  const invalid = await finish(await analyze(await readFile(fixture('invalid-status'))), service.root)
  assert.equal(invalid.status, 'failed')
  assert.match(invalid.error, /line 7: Invalid numeric field status_code/)
  const wide = await finish(await analyze(await readFile(fixture('wide-count'))), service.root)
  assert.equal(wide.status, 'complete', wide.error)
  const widePage = await (await fetch(`${service.root}/${wide.id}/http`)).json()
  assert.equal(widePage.request.bytes, '9007199254740993')

  await new Promise(resolve => service.server.close(resolve))
  const rebuilt = await archive.start({ binary: '/unavailable-engine-for-http-test' })
  const saved = historyUrl(rebuilt.root, `/${job.id}`)
  assert.deepEqual(await (await fetch(saved + '/report')).bytes(), bytes)
  assert.deepEqual(await (await fetch(saved + query)).json(), filtered)
  const list = await (await fetch(historyUrl(rebuilt.root, '?q=198.51.100.80'))).json()
  assert.equal(list.entries[0].records, 110)
  assert.equal(list.entries[0].alerts, 7)
  assert.equal(createHash('sha256').update(await readFile(fixture('synthetic'))).digest('hex'), digest)
  assert.equal((await stat(fixture('synthetic'))).mtimeMs, before.mtimeMs)
})

const correlationFixture = name => new URL(`../../tests/fixtures/correlation/${name}.tsv`, import.meta.url)

async function bundleFixtures(names = [['conn-a', 'conn'], ['dns', 'dns'], ['http', 'http']]) {
  const bytes = await Promise.all(names.map(([name]) => readFile(correlationFixture(name))))
  const manifest = names.map(([name, format], i) => ({
    filename: name + '.tsv', format, sensor: 'sensor-a', capture: 'capture-1', size: bytes[i].length,
  }))
  return { bytes, manifest, body: Buffer.concat(bytes) }
}

function submitBundle(api, manifest, body, options = {}) {
  const query = new URLSearchParams({ manifest: JSON.stringify(manifest), window: '20', threshold: '2' })
  return fetch(`${api}/correlate?${query}`, {
    method: 'POST', body, headers: { 'Content-Type': 'application/octet-stream', ...options.headers },
    signal: AbortSignal.timeout(5000), ...(options.chunked ? { duplex: 'half' } : {}),
  })
}

test('correlates a streamed bundle and preserves source hashes, typed graph and archived report bytes', async t => {
  const archive = await historyTest(t)
  const service = await archive.start()
  const { bytes, manifest, body } = await bundleFixtures()
  // Split both between and within files without trusting transport chunk boundaries.
  async function* chunks() {
    yield body.subarray(0, 10)
    yield body.subarray(10, bytes[0].length + 2)
    yield body.subarray(bytes[0].length + 2)
  }
  const job = await finish(await submitBundle(service.root, manifest, chunks(), { chunked: true }), service.root)
  assert.equal(job.status, 'complete', job.error)
  const path = `${service.root}/${job.id}`
  const data = await (await fetch(path + '/report')).bytes()
  const report = JSON.parse(Buffer.from(data))
  assert.deepEqual(report.evidence.sources.map(source => source.sha256),
    bytes.map(value => createHash('sha256').update(value).digest('hex')))
  assert.equal(new Set(report.evidence.sources.map(source => source.snapshot.id)).size, 3)
  assert.deepEqual(report.correlation.manifest.map(source => source.sensor), ['sensor-a', 'sensor-a', 'sensor-a'])
  assert.deepEqual((await (await fetch(path + '/summary')).json()).report.correlation,
    { total_events: report.correlation.timeline.length })
  const query = '/correlation?view=links&confidence=exact&source=2'
  const exact = await (await fetch(path + query)).json()
  assert.equal(exact.items.length, 2)
  assert.ok(exact.items.every(item => item.association.confidence === 'exact' && item.association.references[0].source === 0))
  assert.equal(exact.items[0].event.detail, 'GET /first/<em>evidence</em> · 200')
  const exactTime = await (await fetch(path +
    '/correlation?type=connection&from=2026-01-01T00:00:13.000000001Z&to=2026-01-01T00:00:13.000000001Z')).json()
  assert.deepEqual(exactTime.items.map(item => item.event.uid), ['CLate'])
  const host = await (await fetch(path + '/correlation?view=hosts&domain=edge.example.test&protocol=DNS')).json()
  assert.ok(host.items.length > 0 && host.items.every(item => item.event.domain === 'edge.example.test'))
  assert.equal((await fetch(path + '/correlation?from=2026-02-30T00:00:00Z')).status, 400)
  assert.equal((await fetch(path + '/correlation?ip=a&ip=b')).status, 400)
  const graph = await (await fetch(path + '/correlation?view=graph&confidence=ambiguous')).json()
  assert.ok(graph.graph.edges.length > 0 && graph.graph.edges.every(edge => edge.confidence === 'ambiguous'))
  assert.ok(graph.graph.edges.length <= 20)
  const save = await fetch(historyUrl(service.root, `/${job.id}`), { method: 'POST' })
  assert.equal(save.status, 201)
  await new Promise(resolve => service.server.close(resolve))
  const restarted = await archive.start({ binary: '/missing-correlation-engine' })
  const saved = historyUrl(restarted.root, `/${job.id}`)
  assert.deepEqual(await (await fetch(saved + '/report')).bytes(), data)
  assert.deepEqual(await (await fetch(saved + query)).json(), exact)
  assert.deepEqual(await Promise.all(manifest.map(file => readFile(correlationFixture(file.filename.slice(0, -4))))), bytes)
})

test('enforces bundle file and total sizes, manifest paths, exact length, and same-origin restrictions', async t => {
  const archive = await historyTest(t)
  const service = await archive.start({ maxBytes: 10, maxBundleBytes: 15 })
  const entry = { filename: 'sample.log', format: 'conn', sensor: 'a', capture: 'b', size: 10 }
  const bad = (manifest, body, options) => submitBundle(service.root, manifest, body, options)
  assert.equal((await bad([entry, entry], Buffer.alloc(20))).status, 413)
  assert.equal((await bad([{ ...entry, size: 11 }, { ...entry, size: 1 }], Buffer.alloc(12))).status, 413)
  const good = [entry, { ...entry, size: 2 }]
  assert.equal((await bad(good, Buffer.alloc(11))).status, 400)
  assert.equal((await bad(good, Buffer.alloc(12), { headers: { 'Sec-Fetch-Site': 'cross-site' } })).status, 403)
  assert.equal((await bad([{ ...entry, filename: '../path' }, good[1]], Buffer.alloc(12))).status, 400)
  assert.equal((await bad([{ ...entry, sensor: 'invalid sensor' }, good[1]], Buffer.alloc(12))).status, 400)
  assert.equal((await bad(Array.from({ length: 10 }, () => ({ ...entry, size: 1 })), Buffer.alloc(10))).status, 400)
  async function* excess() { yield Buffer.alloc(13) }
  assert.equal((await bad(good, excess(), { chunked: true })).status, 413)
  async function* missing() { yield Buffer.alloc(11) }
  assert.equal((await bad(good, missing(), { chunked: true })).status, 400)
})

test('applies one upload deadline to an incomplete evidence bundle and releases the job slot', async t => {
  const archive = await historyTest(t)
  const service = await archive.start({ uploadTimeoutMs: 50 })
  const { manifest, body } = await bundleFixtures()
  const query = new URLSearchParams({ manifest: JSON.stringify(manifest), window: '20', threshold: '2' })
  const status = await new Promise((resolve, reject) => {
    const upload = request(`${service.root}/correlate?${query}`, {
      method: 'POST', headers: { 'Content-Type': 'application/octet-stream' },
    }, response => {
      response.resume()
      response.on('end', () => resolve(response.statusCode))
    })
    upload.on('error', reject)
    upload.setTimeout(2000, () => upload.destroy(new Error('No bundle upload timeout response')))
    upload.write(body.subarray(0, manifest[0].size + 1))
  })
  assert.equal(status, 408)
  for (let attempt = 0; attempt < 30; attempt++) {
    const response = await submitBundle(service.root, manifest, body)
    if (response.status === 409) {
      await response.text()
      await delay(10)
      continue
    }
    assert.equal((await finish(response, service.root)).status, 'complete')
    return
  }
  assert.fail('Timed-out bundle did not release the job slot')
})

test('profiles TLS and certificates, labels connection and DNS links, and reopens the exact report', async t => {
  const archive = await historyTest(t)
  const service = await archive.start()
  const fixtures = [
    ['tls/ssl.tsv', 'ssl'], ['tls/x509.tsv', 'x509'], ['tls/conn.tsv', 'conn'], ['correlation/dns.tsv', 'dns'],
  ]
  const urls = fixtures.map(([path]) => new URL(`../../tests/fixtures/${path}`, import.meta.url))
  const bytes = await Promise.all(urls.map(url => readFile(url)))
  const manifest = fixtures.map(([path, format], i) => ({
    filename: path.split('/').at(-1), format, sensor: 'sensor-tls', capture: 'capture-1', size: bytes[i].length,
  }))
  const captures = await Promise.all(urls.map(url => stat(url)))
  const post = async (body, format) => {
    const params = new URLSearchParams({ filename: 'evidence.tsv', format, window: '60' })
    return finish(await fetch(`${service.root}?${params}`, {
      method: 'POST', body, headers: { 'Content-Type': 'application/octet-stream' },
    }), service.root)
  }
  for (const [i, format] of ['zeek-ssl', 'zeek-x509'].entries()) {
    const solo = await post(bytes[i], format)
    assert.equal(solo.status, 'complete', solo.error)
    const result = await (await fetch(`${service.root}/${solo.id}/tls?view=${i ? 'certificates' : 'sessions'}`)).json()
    assert.equal(result.total, i ? 5 : 25)
    assert.deepEqual(result.context, [])
  }
  const mixed = await finish(await submitBundle(service.root, manifest, Buffer.concat(bytes)), service.root)
  assert.equal(mixed.status, 'complete', mixed.error)
  const path = `${service.root}/${mixed.id}`
  const raw = await (await fetch(path + '/report')).bytes()
  const report = JSON.parse(Buffer.from(raw))
  assert.deepEqual(report.evidence.sources.map(row => row.sha256),
    bytes.map(body => createHash('sha256').update(body).digest('hex')))
  const summary = await (await fetch(path + '/summary')).json()
  assert.deepEqual(summary.report.tls, { total_records: 25 })
  assert.deepEqual(summary.report.certificates, { total_records: 5 })
  const first = await (await fetch(path + '/tls')).json()
  assert.equal(first.sessions.length, 20)
  const last = await (await fetch(path + '/tls?offset=20')).json()
  assert.equal(last.sessions.length, 5)
  const query = '/tls?view=sessions&q=WEB.EXAMPLE.TEST'
  const web = await (await fetch(path + query)).json()
  assert.equal(web.sessions[0].uid, 'CWeb')
  assert.deepEqual(web.links[0].references, [{ source: 1, line: 6 }])
  assert.ok(web.context.some(link => link.method === 'sensor_capture_uid' && link.confidence === 'exact'))
  assert.ok(web.context.some(link => link.method === 'dns_answer_ttl' && link.confidence === 'ambiguous'))
  const inventory = await (await fetch(path + '/tls?view=certificates&q=web.example.test')).json()
  assert.ok(inventory.certificates.some(row => row.subject === 'CN=<em>Recorded certificate</em>'))
  const findings = await (await fetch(path + '/tls?view=findings')).json()
  assert.equal(findings.findings.filter(row => row.rule === 'certificate_outside_validity').length, 2)
  assert.equal((await fetch(path + '/tls?view=unknown')).status, 400)
  assert.equal((await fetch(path + '/tls', { headers: { 'Sec-Fetch-Site': 'cross-site' } })).status, 403)
  assert.equal((await fetch(historyUrl(service.root, `/${mixed.id}`), { method: 'POST' })).status, 201)
  await new Promise(resolve => service.server.close(resolve))
  const restarted = await archive.start({ binary: '/unavailable-tls-engine' })
  const saved = historyUrl(restarted.root, `/${mixed.id}`)
  assert.deepEqual(await (await fetch(saved + '/report')).bytes(), raw)
  assert.deepEqual(await (await fetch(saved + query)).json(), web)
  assert.deepEqual(await Promise.all(urls.map(url => readFile(url))), bytes)
  assert.deepEqual((await Promise.all(urls.map(url => stat(url)))).map(info => info.mtimeMs),
    captures.map(info => info.mtimeMs))
})
