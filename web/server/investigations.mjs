import { spawn } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { createReadStream, rmSync } from 'node:fs'
import { mkdtemp, mkdir, open, readFile, rm, stat } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { pipeline } from 'node:stream/promises'
import { ALERT_PAGE_SIZE, MAX_CORRELATION_UPLOAD_BYTES, MAX_REPORT_BYTES, MAX_RESULT_RESPONSE_BYTES, MAX_UPLOAD_BYTES } from '../investigation-limits.mjs'
import { createHistory, HistoryError, historyIdPattern, reportDigest } from './history.mjs'
import { dnsPage } from './dns.mjs'
import { httpPage } from './http.mjs'
import { ProtocolPageError } from './protocolPage.mjs'
import { tlsPage } from './tls.mjs'
import { correlationPage } from './correlation.mjs'
import { CorrelationUploadError, readSourceManifest, receiveBundle, safeFilename } from './correlationUpload.mjs'

const protocolResources = new Map([['dns', dnsPage], ['http', httpPage], ['correlation', correlationPage]])
const protocolType = new Map([['zeek-dns', 'dns'], ['zeek-http', 'http'], ['zeek-ssl', 'tls'], ['zeek-x509', 'certificates'], ['correlation', 'correlation']])

const enginePath = fileURLToPath(new URL('../../build/graph', import.meta.url))
const RETAINED_JOBS = 3
const JOB_LIFETIME = 30 * 60_000
const EMPTY_MAP = { type: 'FeatureCollection', features: [] }
const unknownGeography = { status: 'unknown', points: EMPTY_MAP, lines: EMPTY_MAP }

class RequestError extends Error {
  constructor(status, message) { super(message); this.status = status }
}

function send(response, status, body) {
  const json = JSON.stringify(body)
  if (Buffer.byteLength(json) > MAX_RESULT_RESPONSE_BYTES) {
    return send(response, 422, { error: 'This result is too large to display. Download the engine report instead.' })
  }
  response.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  })
  response.end(json)
}

function sameOrigin(request) {
  const { host, origin, 'sec-fetch-site': site } = request.headers
  return request.socket.remoteAddress === '127.0.0.1' &&
    (host === `127.0.0.1:${request.socket.localPort}` || host === `localhost:${request.socket.localPort}`) &&
    (origin === undefined || origin === `http://${host}`) &&
    (site === undefined || site === 'same-origin' || site === 'none')
}

function integer(value, max, min = 1) {
  if (value === null || !/^\d{1,10}$/.test(value)) return null
  const n = Number(value)
  return n >= min && n <= max ? n : null
}

function readSettings(url) {
  const params = url.searchParams
  const format = params.get('format')
  const keys = protocolType.has(format) ? ['filename', 'format', 'window'] : ['filename', 'format', 'threshold', 'window']
  if ([...params.keys()].length !== keys.length || keys.some(key => params.getAll(key).length !== 1)) {
    throw new RequestError(400, 'Supply each required investigation setting once.')
  }
  const filename = params.get('filename')
  if (!safeFilename(filename)) {
    throw new RequestError(400, 'Choose a file with a simple name, without directory separators or control characters.')
  }
  if (!['csv', 'zeek', 'zeek-dns', 'zeek-http', 'zeek-ssl', 'zeek-x509'].includes(format)) throw new RequestError(400, 'Choose CSV or Zeek conn.log, dns.log, http.log, ssl.log, or x509.log.')
  const threshold = protocolType.has(format) ? undefined : integer(params.get('threshold'), 65536)
  const window = integer(params.get('window'), 2147483647)
  if (threshold === null || window === null) {
    throw new RequestError(400, 'Use a port threshold of 1–65,536 and a window of 1–2,147,483,647 seconds.')
  }
  return { filename, format, threshold, window }
}

function uploadDeadline(request, response, timeoutMs) {
  return setTimeout(() => {
    if (response.destroyed) return request.destroy()
    response.setHeader('Connection', 'close')
    response.once('finish', () => request.destroy())
    send(response, 408, { error: 'Evidence upload timed out.' })
  }, timeoutMs)
}

async function receive(request, response, path, maxBytes, timeoutMs) {
  const file = await open(path, 'wx', 0o600)
  const hash = createHash('sha256')
  let bytes = 0
  const timer = uploadDeadline(request, response, timeoutMs)
  try {
    for await (const chunk of request.iterator({ destroyOnReturn: false })) {
      bytes += chunk.length
      if (bytes > maxBytes) throw new RequestError(413, 'Evidence exceeds the upload limit.')
      hash.update(chunk)
      await file.writeFile(chunk)
    }
    if (!bytes) throw new RequestError(400, 'Select a nonempty evidence file.')
    return { bytes, sha256: hash.digest('hex') }
  } finally {
    clearTimeout(timer)
    await file.close()
  }
}

function topCounts(values, limit) {
  return Object.fromEntries(Object.entries(values)
    .sort(([a, x], [b, y]) => y - x || a.localeCompare(b)).slice(0, limit))
}

function summarize(report) {
  const { traffic, port_scan_alerts: alerts, dns, http, tls, certificates, correlation, ...metadata } = report
  return {
    report: {
      ...metadata,
      ...(dns ? { dns: { total_records: dns.total_records } } : {}),
      ...(http ? { http: { total_records: http.total_records } } : {}),
      ...(tls ? { tls: { total_records: tls.total_records } } : {}),
      ...(certificates ? { certificates: { total_records: certificates.total_records } } : {}),
      ...(correlation ? { correlation: { total_events: correlation.timeline.length } } : {}),
      traffic: {
        ...traffic,
        protocol_counts: topCounts(traffic.protocol_counts, 12),
        source_ip_counts: topCounts(traffic.source_ip_counts, 40),
        destination_port_counts: [...traffic.destination_port_counts].sort((a, b) => b.records - a.records || a.port - b.port).slice(0, 8),
      },
      port_scan_alerts: alerts.slice(0, 5),
    },
    counts: {
      alerts: alerts.length,
      sourceIps: Object.keys(traffic.source_ip_counts).length,
      protocols: Object.keys(traffic.protocol_counts).length,
      destinationPorts: traffic.destination_port_counts.length,
    },
  }
}

async function serveReport(response, url, resource, result) {
  if (resource === 'summary') return send(response, 200, result.summary)
  if (resource === 'geojson') return send(response, 200, result.geojson)
  const protocolPage = resource === 'tls' ? tlsPage : protocolResources.get(resource)
  if (protocolPage) {
    try {
      const page = protocolPage(resource === 'tls' ? result : result[resource], url.searchParams)
      if (!page) throw new RequestError(404, `This report has no ${resource.toUpperCase()} investigation.`)
      return send(response, 200, page)
    } catch (error) {
      if (error instanceof ProtocolPageError) throw new RequestError(400, error.message)
      throw error
    }
  }
  if (resource === 'alerts') {
    const offset = url.searchParams.has('offset')
      ? integer(url.searchParams.get('offset'), result.alerts.length, 0)
      : 0
    if (offset === null) throw new RequestError(400, 'Invalid alert page offset.')
    return send(response, 200, {
      items: result.alerts.slice(offset, offset + ALERT_PAGE_SIZE), offset, total: result.alerts.length,
    })
  }
  response.writeHead(200, {
    'Content-Type': 'application/json',
    'Content-Disposition': 'attachment; filename="investigation_report.json"',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  })
  if (result.reportBytes) response.end(result.reportBytes)
  else await pipeline(createReadStream(result.path), response)
}

function runEngine(binary, job, settings, timeoutMs) {
  const { filename, format, threshold, window, bundle } = settings
  const args = bundle ? [
    'correlate', ...bundle.files.flatMap(source => ['--source', source.format, source.sensor, source.capture, source.path]),
    '--window', String(window), '--port-threshold', String(threshold),
  ] : [
    'analyze', '--input', `input/${filename}`, '--format', format,
    ...(format === 'zeek-x509' ? [] : protocolType.has(format) ? [`--${protocolType.get(format)}-window`, String(window)]
      : ['--port-threshold', String(threshold), '--window', String(window)]),
  ]
  return new Promise((resolveRun, rejectRun) => {
    const child = spawn(binary, [...args, '--output', 'report.json'], {
      cwd: job.directory, shell: false, stdio: ['ignore', 'ignore', 'pipe'],
      env: { ...process.env, TMPDIR: job.directory },
    })
    job.child = child
    let timedOut = false
    let stderr = ''
    child.stderr.on('data', chunk => {
      if (stderr.length < 2048) stderr += chunk.toString().slice(0, 2048 - stderr.length)
    })
    const timer = setTimeout(() => { timedOut = true; child.kill('SIGKILL') }, timeoutMs)
    child.once('error', () => {
      clearTimeout(timer)
      rejectRun(new RequestError(503, 'The C++ engine could not start. Build the graph target and check GRAPH_BINARY.'))
    })
    child.once('close', code => {
      clearTimeout(timer)
      job.child = undefined
      if (timedOut) rejectRun(new RequestError(408, 'The investigation exceeded the engine time limit.'))
      else if (code !== 0) rejectRun(new RequestError(422, stderr.trim() || 'The C++ engine could not analyze the evidence.'))
      else resolveRun()
    })
  })
}

export function createInvestigationService({
  binary = resolve(process.env.GRAPH_BINARY || enginePath),
  maxBytes = MAX_UPLOAD_BYTES, maxBundleBytes = MAX_CORRELATION_UPLOAD_BYTES, uploadTimeoutMs = 15_000, engineTimeoutMs = 30_000,
  jobLifetimeMs = JOB_LIFETIME, historyDirectory, historyMaxEntries, historyMaxBytes,
  servedDirectories = /** @type {string[]} */ ([]),
} = {}) {
  const jobs = new Map()
  const history = createHistory({
    directory: historyDirectory, servedDirectories, maxEntries: historyMaxEntries, maxBytes: historyMaxBytes,
  })
  let working = false
  let closed = false

  async function cleanUp(job) {
    if (job.directory) await rm(job.directory, { recursive: true, force: true }).catch(() => {})
  }

  function evict(id, job) {
    jobs.delete(id)
    clearTimeout(job.expiryTimer)
    return cleanUp(job)
  }

  async function analyze(job, settings, uploaded) {
    try {
      await runEngine(binary, job, settings, engineTimeoutMs)
      const path = join(job.directory, 'report.json')
      if ((await stat(path)).size > MAX_REPORT_BYTES) {
        throw new RequestError(422, 'The report exceeds the dashboard size limit. Run the CLI directly for this dataset.')
      }
      const bytes = await readFile(path)
      const report = JSON.parse(bytes.toString('utf8'), (_key, value) => {
        if (typeof value === 'number' && !Number.isSafeInteger(value)) {
          throw new RequestError(422, 'The report contains values outside the dashboard’s safe integer range.')
        }
        return value
      })
      const evidence = report.evidence?.sources ?? []
      const captures = settings.bundle ? uploaded : [uploaded]
      if (report.schema_version !== 1 || evidence.length !== captures.length ||
          evidence.some((source, i) => source.sha256 !== captures[i].sha256 || source.snapshot?.size_bytes !== captures[i].bytes)) {
        throw new RequestError(422, 'The engine report did not match the uploaded evidence.')
      }
      if (report.geography?.status !== 'unknown' || report.geography.traffic_summaries?.length !== 0) {
        throw new RequestError(422, 'The engine did not produce the expected report for unlocated evidence.')
      }
      const protocol = protocolType.get(settings.format)
      for (const section of new Set(protocolType.values())) {
        const expected = section === protocol ||
          (protocol === 'correlation' && ((section === 'tls' && settings.bundle.files.some(file => file.format === 'ssl')) ||
                                        (section === 'certificates' && settings.bundle.files.some(file => file.format === 'x509'))))
        if (Boolean(report[section]) !== expected) {
          throw new RequestError(422, 'The engine did not produce the requested investigation type.')
        }
      }
      job.dns = report.dns
      job.http = report.http
      job.tls = report.tls
      job.certificates = report.certificates
      job.correlation = report.correlation
      if (settings.bundle) {
        const manifest = report.correlation.manifest
        if (manifest.length !== captures.length || new Set(evidence.map(source => source.snapshot.id)).size !== captures.length ||
            manifest.some((item, i) => {
              const expected = settings.bundle.files[i]
              return item.source !== i || item.filename !== expected.path || item.original_filename !== expected.filename ||
                evidence[i].filename !== expected.path ||
                item.sensor !== expected.sensor || item.capture !== expected.capture || item.format !== expected.format
            })) throw new RequestError(422, 'The engine manifest did not match the uploaded source identities.')
      }
      job.summary = summarize(report)
      if (Buffer.byteLength(JSON.stringify(job.summary)) > MAX_RESULT_RESPONSE_BYTES) {
        throw new RequestError(422, 'The report summary exceeds the dashboard response limit. Run the CLI directly for this dataset.')
      }
      job.alerts = report.port_scan_alerts
      job.reportSha256 = reportDigest(bytes)
      await rm(join(job.directory, 'input'), { recursive: true, force: true })
      job.status = 'complete'
    } catch (error) {
      job.status = 'failed'
      job.error = error instanceof RequestError ? error.message : 'Could not process the engine report.'
      await cleanUp(job)
    } finally {
      if (closed) await cleanUp(job)
      else {
        job.expiryTimer = setTimeout(() => { void evict(job.id, job) }, jobLifetimeMs)
        job.expiryTimer.unref()
      }
      working = false
    }
  }

  async function historyRoute(request, response, url) {
    const search = url.searchParams.get('q') ?? ''
    if (request.method === 'GET' && url.pathname === '/api/history') {
      if (search.length > 128 || url.searchParams.getAll('q').length > 1) {
        throw new RequestError(400, 'Use a search of at most 128 characters.')
      }
      return send(response, 200, history.list(search))
    }
    const route = /^\/api\/history\/([^/]+)(?:\/(summary|alerts|geojson|report|dns|http|correlation|tls))?$/.exec(url.pathname)
    if (!route || !historyIdPattern.test(route[1])) throw new RequestError(404, 'Unknown investigation ID.')
    const [, id, resource] = route
    if (resource && request.method === 'GET') {
      const saved = history.read(id)
      return serveReport(response, url, resource, {
        reportBytes: saved.reportBytes,
        geojson: saved.geojson,
        alerts: saved.report.port_scan_alerts,
        dns: saved.report.dns, http: saved.report.http, correlation: saved.report.correlation,
        tls: saved.report.tls, certificates: saved.report.certificates,
        summary: resource === 'summary' ? summarize(saved.report) : undefined,
      })
    }
    if (resource || !['POST', 'DELETE'].includes(request.method)) {
      throw new RequestError(404, 'Unknown history endpoint.')
    }
    if (request.headers['transfer-encoding'] || Number(request.headers['content-length'] ?? 0) !== 0) {
      throw new RequestError(400, 'History actions do not accept uploads.')
    }
    if (request.method === 'DELETE') {
      history.remove(id)
      return send(response, 200, { id, deleted: true })
    }
    const job = jobs.get(id)
    if (job?.status !== 'complete') {
      throw new RequestError(409, 'Only a completed, unexpired investigation can be saved.')
    }
    let reportBytes
    try {
      reportBytes = await readFile(join(job.directory, 'report.json'))
    } catch {
      throw new RequestError(404, 'The live report expired before it could be saved.')
    }
    if (reportBytes.length > MAX_REPORT_BYTES || reportDigest(reportBytes) !== job.reportSha256) {
      throw new RequestError(422, 'The live report changed after analysis and could not be archived.')
    }
    if (closed) throw new RequestError(503, 'The local service is shutting down.')
    const created = history.save({
      id, createdAt: job.createdAt, report: JSON.parse(reportBytes.toString('utf8')),
      reportBytes, geojson: unknownGeography,
    })
    return send(response, created ? 201 : 200, { id, saved: true })
  }

  async function route(request, response) {
    if (!sameOrigin(request) || closed) throw new RequestError(403, 'The investigation service accepts same-origin loopback requests only.')
    const url = new URL(request.url, 'http://127.0.0.1')
    if (url.pathname === '/api/history' || url.pathname.startsWith('/api/history/')) {
      return historyRoute(request, response, url)
    }
    if (['/api/investigations', '/api/investigations/correlate'].includes(url.pathname) && request.method === 'POST') {
      const correlation = url.pathname.endsWith('/correlate')
      let settings
      if (correlation) {
        const params = url.searchParams
        const required = ['manifest', 'window', 'threshold']
        const window = integer(params.get('window'), 2147483647)
        const threshold = integer(params.get('threshold'), 65536)
        if (!window || !threshold || [...params].length !== required.length || required.some(key => params.getAll(key).length !== 1)) {
          throw new RequestError(400, 'Supply the source manifest, window, and port threshold once.')
        }
        settings = { format: 'correlation', bundle: readSourceManifest(params.get('manifest'), maxBytes, maxBundleBytes), window, threshold }
      } else {
        settings = readSettings(url)
      }
      if (request.headers['content-type'] !== 'application/octet-stream' || request.headers['content-encoding']) {
        throw new RequestError(415, 'Send the original file as an uncompressed binary upload.')
      }
      const declared = Number(request.headers['content-length'])
      if (declared > (correlation ? maxBundleBytes : maxBytes)) throw new RequestError(413, 'Evidence exceeds the upload limit.')
      if (correlation && request.headers['content-length'] && declared !== settings.bundle.size) {
        throw new RequestError(400, 'Content length does not match the source manifest.')
      }
      if (working) throw new RequestError(409, 'Another investigation is running. Try again when it finishes.')
      working = true
      const job = { id: randomUUID(), status: 'running', createdAt: new Date().toISOString() }
      try {
        job.directory = await mkdtemp(join(tmpdir(), 'graph-dashboard-'))
        await mkdir(join(job.directory, 'input'), { mode: 0o700 })
        let uploaded
        if (correlation) {
          const timer = uploadDeadline(request, response, uploadTimeoutMs)
          try { uploaded = await receiveBundle(request, job.directory, settings.bundle.files) }
          finally { clearTimeout(timer) }
        } else {
          uploaded = await receive(request, response, join(job.directory, 'input', settings.filename), maxBytes, uploadTimeoutMs)
        }
        if (closed) throw new RequestError(503, 'The local service is shutting down.')
        while (jobs.size >= RETAINED_JOBS) {
          const [id, oldest] = jobs.entries().next().value
          await evict(id, oldest)
        }
        jobs.set(job.id, job)
        send(response, 202, { id: job.id, status: job.status })
        void analyze(job, settings, uploaded)
      } catch (error) {
        await cleanUp(job)
        working = false
        throw error
      }
      return
    }
    const match = /^\/api\/investigations\/([a-f0-9-]{36})(?:\/(summary|alerts|geojson|report|dns|http|correlation|tls))?$/.exec(url.pathname)
    if (request.method !== 'GET' || !match) throw new RequestError(404, 'Unknown investigation endpoint.')
    const [, id, resource] = match
    const job = jobs.get(id)
    if (!job) throw new RequestError(404, 'This investigation has expired or is unavailable.')
    if (!resource) return send(response, 200, { id, status: job.status, error: job.error })
    if (job.status !== 'complete') throw new RequestError(409, job.error || 'The investigation is still running.')
    return serveReport(response, url, resource, {
      summary: job.summary, alerts: job.alerts, geojson: unknownGeography, dns: job.dns, http: job.http, correlation: job.correlation, tls: job.tls, certificates: job.certificates,
      path: join(job.directory, 'report.json'),
    })
  }

  return {
    handle(request, response, next) {
      if (!request.url?.startsWith('/api/')) return next()
      route(request, response).catch(error => {
        if (response.headersSent || response.destroyed) return
        if (!request.complete) response.setHeader('Connection', 'close')
        if (error instanceof RequestError || error instanceof HistoryError || error instanceof CorrelationUploadError) send(response, error.status, { error: error.message })
        else send(response, 500, { error: 'The local investigation service could not complete the request.' })
      })
    },
    close() {
      closed = true
      for (const job of jobs.values()) {
        clearTimeout(job.expiryTimer)
        job.child?.kill('SIGKILL')
        if (job.directory) {
          try { rmSync(job.directory, { recursive: true, force: true, maxRetries: 3 }) } catch { /* best effort */ }
        }
      }
      jobs.clear()
      history.close()
    },
  }
}
