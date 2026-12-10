import { z } from 'zod'
import { alertSchema, reportSchema } from './data'
import { MAX_CORRELATION_FILES, MAX_CORRELATION_UPLOAD_BYTES, MAX_UPLOAD_BYTES } from '../investigation-limits.mjs'

const base = '/api/investigations'
const jobStatusSchema = z.object({
  id: z.uuid(),
  status: z.enum(['running', 'complete', 'failed']),
  error: z.string().optional(),
})
const count = z.int().nonnegative()
const countsSchema = z.object({
  alerts: count,
  sourceIps: count,
  protocols: count,
  destinationPorts: count,
})
const summarySchema = z.object({ report: reportSchema, counts: countsSchema })
const alertPageSchema = z.object({ items: z.array(alertSchema), offset: count, total: count })
const emptyFeatures = z.object({ type: z.literal('FeatureCollection'), features: z.array(z.never()) })
const geojsonSchema = z.object({ status: z.literal('unknown'), points: emptyFeatures, lines: emptyFeatures })
const historyEntrySchema = z.discriminatedUnion('corrupt', [
  z.object({ id: z.uuid(), corrupt: z.literal(true) }),
  z.object({
    id: z.uuid(), corrupt: z.literal(false), createdAt: z.iso.datetime(), savedAt: z.iso.datetime(),
    generatedAt: z.iso.datetime(), records: count, alerts: count, sizeBytes: count,
    sources: z.array(z.object({ filename: z.string(), sha256: z.string().regex(/^[a-f0-9]{64}$/) })),
  }),
])
const historySchema = z.object({
  entries: z.array(historyEntrySchema),
  usage: z.object({ entries: count, bytes: count, maxEntries: count, maxBytes: count }),
})

export type InvestigationCounts = z.infer<typeof countsSchema>
export type InvestigationSettings = { format: 'csv' | 'zeek' | 'zeek-dns' | 'zeek-http' | 'zeek-ssl' | 'zeek-x509'; threshold: string; window: string }
const historyBase = '/api/history'
const resultPath = (id: string, archived: boolean) => `${archived ? historyBase : base}/${encodeURIComponent(id)}`
export const reportDownload = (id: string, archived = false) => `${resultPath(id, archived)}/report`
export type HistoryResponse = z.infer<typeof historySchema>

async function request<T>(url: string, schema: z.ZodType<T>, signal: AbortSignal, init?: RequestInit) {
  const timeout = AbortSignal.timeout(init?.method === 'POST' ? 20_000 : 8_000)
  let response: Response
  try {
    response = await fetch(url, {
      ...init, cache: 'no-store', signal: AbortSignal.any([signal, timeout]),
    })
  } catch {
    if (timeout.aborted && !signal.aborted) throw new Error('The local service took too long to respond.')
    throw new Error('Could not reach the local investigation service.')
  }
  const value: unknown = await response.json().catch(() => null)
  if (!response.ok) {
    const message = z.object({ error: z.string() }).safeParse(value)
    throw new Error(message.success ? message.data.error : `Local service returned HTTP ${response.status}. Start the dashboard through Vite.`)
  }
  const parsed = schema.safeParse(value)
  if (!parsed.success) throw new Error('The local service returned an unexpected response.')
  return parsed.data
}

export function startInvestigation(file: File, settings: InvestigationSettings, signal: AbortSignal) {
  if (!file.size || file.size > MAX_UPLOAD_BYTES) throw new Error('Select a nonempty file up to 32 MiB.')
  const { format, window, threshold } = settings
  const params = new URLSearchParams({ filename: file.name, format, window })
  if (format === 'csv' || format === 'zeek') params.set('threshold', threshold)
  return request(`${base}?${params}`, jobStatusSchema, signal, {
    method: 'POST', body: file, headers: { 'Content-Type': 'application/octet-stream' },
  })
}

export async function waitForInvestigation(id: string, signal: AbortSignal, pollMs = 350) {
  const deadline = Date.now() + 45_000
  while (!signal.aborted && Date.now() < deadline) {
    const job = await request(`${base}/${encodeURIComponent(id)}`, jobStatusSchema, signal)
    if (job.status === 'failed') throw new Error(job.error ?? 'The investigation failed.')
    if (job.status === 'complete') return job
    await new Promise(resolve => setTimeout(resolve, pollMs))
  }
  if (signal.aborted) throw signal.reason
  throw new Error('The investigation did not finish within the polling limit.')
}

export function loadInvestigation(id: string, signal: AbortSignal, archived = false) {
  return request(`${resultPath(id, archived)}/summary`, summarySchema, signal)
}

export function loadInvestigationAlerts(id: string, offset: number, signal: AbortSignal, archived = false) {
  return request(`${resultPath(id, archived)}/alerts?offset=${offset}`, alertPageSchema, signal)
}

export function loadInvestigationGeoJSON(id: string, signal: AbortSignal, archived = false) {
  return request(`${resultPath(id, archived)}/geojson`, geojsonSchema, signal)
}

const distribution = z.array(z.object({ name: z.string(), records: count }))
const dnsPageSchema = z.object({
  source_index: count, total: count, finding_total: count,
  settings: z.object({
    window_seconds: count, query_rate: count, failures: count, distinct_subdomains: count,
    label_length: count, label_digits: count, low_ttl_seconds: count, changing_addresses: count, txt_queries: count,
  }),
  hosts: distribution, responses: distribution,
  observations: z.array(z.object({
    line: count, timestamp: z.string(), time_utc: z.iso.datetime(), source_ip: z.string(), resolver_ip: z.string(),
    query: z.string(), domain: z.string(), query_type: z.string(), response_code: z.string(),
    answers: z.array(z.string()), ttls_seconds: z.array(z.string()),
  })),
  findings: z.array(z.object({
    rule: z.string(), source_ip: z.string(), resolver_ip: z.string(), domain: z.string(),
    metric: z.string(), value: count, threshold: count, benign_explanation: z.string(),
    first_seen_utc: z.iso.datetime(), last_seen_utc: z.iso.datetime(), lines: z.array(count),
  })),
})
export type DnsPage = z.infer<typeof dnsPageSchema>

export function loadDns(id: string, q: string, offset: number, findingOffset: number, signal: AbortSignal, archived = false) {
  const params = new URLSearchParams({ q, offset: String(offset), findingOffset: String(findingOffset) })
  return request(`${resultPath(id, archived)}/dns?${params}`, dnsPageSchema, signal)
}

const decimal = z.string().regex(/^\d{1,20}$/)
const bodyStats = z.object({ bytes: decimal, known: count, missing: count, zero: count })
const httpPageSchema = z.object({
  source_index: count, total: count, finding_total: count, limitations: z.string(),
  settings: z.object({ window_seconds: count, period_tolerance_ms: count, minimum_user_agents: count }),
  request: bodyStats, response: bodyStats,
  distributions: z.object({
    methods: distribution, statuses: distribution, agents: distribution,
    domains: distribution, uris: distribution, hosts: distribution,
  }),
  minutes: z.array(z.object({ minute_utc: z.iso.datetime(), records: count })),
  observations: z.array(z.object({
    line: count, timestamp: z.string(), time_utc: z.iso.datetime(), uid: z.string(),
    source_ip: z.string(), destination_ip: z.string(), source_port: count.nullable(), destination_port: count.nullable(),
    method: z.string(), host: z.string(), domain: z.string(), uri: z.string(), referrer: z.string(), user_agent: z.string(),
    status_code: count.nullable(), request_body_bytes: decimal.nullable(), response_body_bytes: decimal.nullable(),
    request_mime_types: z.array(z.string()), response_mime_types: z.array(z.string()),
  })),
  findings: z.array(z.object({
    rule: z.string(), source_ip: z.string(), target: z.string(), uri: z.string(), user_agent: z.string(),
    metric: z.string(), value: decimal, threshold: decimal, comparison: z.enum(['at_least', 'at_most']),
    first_seen_utc: z.iso.datetime(), last_seen_utc: z.iso.datetime(), lines: z.array(count),
    limitation: z.string(), benign_explanation: z.string(),
  })),
})
export type HttpPage = z.infer<typeof httpPageSchema>
export type HttpQuery = { domain: string; uri: string; offset: number; findingOffset: number }

export function loadHttp(id: string, query: HttpQuery, signal: AbortSignal, archived = false) {
  const { domain, uri, offset, findingOffset } = query
  const params = new URLSearchParams({ domain, uri, offset: String(offset), findingOffset: String(findingOffset) })
  return request(`${resultPath(id, archived)}/http?${params}`, httpPageSchema, signal)
}

export type EvidenceFile = { file: File; format: 'conn' | 'dns' | 'http' | 'ssl' | 'x509'; sensor: string; capture: string }

export function startCorrelation(sources: EvidenceFile[], window: string, threshold: string, signal: AbortSignal) {
  if (sources.length < 2 || sources.length > MAX_CORRELATION_FILES) throw new Error('Choose two to nine evidence files.')
  const sizes = sources.map(({ file }) => file.size)
  if (sizes.some(size => size < 1 || size > MAX_UPLOAD_BYTES) ||
      sizes.reduce((a, b) => a + b, 0) > MAX_CORRELATION_UPLOAD_BYTES) {
    throw new Error('Use files up to 32 MiB each and 64 MiB total.')
  }
  const manifest = sources.map(({ file, ...source }) => ({ ...source, filename: file.name, size: file.size }))
  const params = new URLSearchParams({ manifest: JSON.stringify(manifest), window, threshold })
  return request(`${base}/correlate?${params}`, jobStatusSchema, signal, {
    method: 'POST', body: new Blob(sources.map(source => source.file)), headers: { 'Content-Type': 'application/octet-stream' },
  })
}

export type CorrelationView = 'timeline' | 'links' | 'hosts' | 'graph'
export type CorrelationQuery = {
  view: CorrelationView; ip: string; domain: string; protocol: string; type: string
  source: string; from: string; to: string; confidence: string; offset: number
}

const confidenceSchema = z.enum(['exact', 'inferred', 'ambiguous', 'unmatched'])
const correlationEvent = z.object({
  id: count, source: count, line: count, type: z.string(), time_utc: z.iso.datetime(), timestamp: z.string(),
  uid: z.string(), origin: z.string(), responder: z.string(), protocol: z.string(), domain: z.string(), detail: z.string(),
  origin_port: count.nullable(), responder_port: count.nullable(), answers: z.array(z.string()), ttls_seconds: z.array(z.string()),
  supporting_lines: z.array(count), last_utc: z.string(), limitation: z.string(), benign: z.string(),
})
const correlationLink = z.object({
  id: count, confidence: confidenceSchema, method: z.string(), limitation: z.string(),
  candidate_count: count, references: z.array(correlationEvent),
})
const graphSchema = z.object({
  nodes: z.array(z.object({ id: count, type: z.string(), label: z.string(), sensor: z.string(), capture: z.string() })),
  edges: z.array(z.object({ from: count, to: count, type: z.string(), confidence: z.string(), event: count })),
})
const correlationPage = z.object({
  manifest: z.array(z.object({ source: count, sensor: z.string(), capture: z.string(), format: z.string(), filename: z.string() })),
  counts: z.object({ exact: count, inferred: count, ambiguous: count, unmatched: count }),
  window_seconds: count, methodology: z.string(), limitations: z.string(), warnings: z.array(z.string()),
  protocols: z.array(z.string()), types: z.array(z.string()), hosts: distribution,
  total: count, offset: count, graph: graphSchema.nullable(),
  items: z.array(z.object({ event: correlationEvent, association: correlationLink.nullable(), context: z.array(count) })),
})
export type CorrelationPage = z.infer<typeof correlationPage>

export function loadCorrelation(id: string, query: CorrelationQuery, signal: AbortSignal, archived = false) {
  const params = new URLSearchParams(Object.entries(query).map(([key, value]) => [key, String(value)]))
  return request(`${resultPath(id, archived)}/correlation?${params}`, correlationPage, signal)
}

export type TlsView = 'sessions' | 'certificates' | 'findings'
const tlsRef = z.object({ source: count, line: count })
const tlsSession = tlsRef.extend({
  time_utc: z.iso.datetime(), timestamp: z.string(), uid: z.string(), origin: z.string(), responder: z.string(),
  origin_port: count.nullable(), responder_port: count.nullable(), server_name: z.string(), version: z.string(), cipher: z.string(),
  established: z.boolean().nullable(), resumed: z.boolean().nullable(), issuer: z.string(), subject: z.string(),
  ja3: z.string(), ja4: z.string(), validation: z.string(), validation_code: count.nullable(),
})
const certRecord = tlsRef.extend({
  time_utc: z.iso.datetime(), timestamp: z.string(), uid: z.string(), fuid: z.string(), fingerprint: z.string(),
  issuer: z.string(), subject: z.string(), serial: z.string(), not_before_utc: z.string(), not_after_utc: z.string(),
  key_type: z.string(), key_length: count.nullable(), key_algorithm: z.string(), signature_algorithm: z.string(),
  validation: z.string(), san_dns: z.array(z.string()), san_ip: z.array(z.string()), san_uri: z.array(z.string()), san_email: z.array(z.string()),
})
const tlsPageSchema = z.object({
  total: count, offset: count, session_count: count, certificate_count: count, finding_count: count,
  statistics: z.record(z.string(), distribution), limitations: z.string(),
  sessions: z.array(tlsSession), certificates: z.array(certRecord),
  findings: z.array(z.object({
    rule: z.string(), entity: z.string(), metric: z.string(), value: count, threshold: count, comparison: z.string(),
    first_utc: z.iso.datetime(), last_utc: z.iso.datetime(), limitation: z.string(), benign: z.string(),
    references: z.array(tlsRef),
  })),
  links: z.array(z.object({
    session: tlsRef, method: z.string(), confidence: confidenceSchema, role: z.string(), references: z.array(tlsRef),
  })),
  context: z.array(z.object({
    session: z.string(), method: z.string(), confidence: confidenceSchema, limitation: z.string(),
    references: z.array(tlsRef.extend({ domain: z.string(), uid: z.string(), time_utc: z.iso.datetime() })),
  })),
})
export type TlsPage = z.infer<typeof tlsPageSchema>

export function loadTls(id: string, view: TlsView, q: string, offset: number, signal: AbortSignal, archived = false) {
  const params = new URLSearchParams({ view, q, offset: String(offset) })
  return request(`${resultPath(id, archived)}/tls?${params}`, tlsPageSchema, signal)
}

export function listHistory(search: string, signal: AbortSignal) {
  return request(`${historyBase}?${new URLSearchParams({ q: search })}`, historySchema, signal)
}

export function saveHistory(id: string, signal: AbortSignal) {
  return request(resultPath(id, true), z.object({ id: z.uuid(), saved: z.literal(true) }), signal, { method: 'POST' })
}

export function deleteHistory(id: string, signal: AbortSignal) {
  return request(resultPath(id, true), z.object({ id: z.uuid(), deleted: z.literal(true) }), signal, { method: 'DELETE' })
}
