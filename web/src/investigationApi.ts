import { z } from 'zod'
import { alertSchema, reportSchema } from './data'
import { MAX_UPLOAD_BYTES } from '../investigation-limits.mjs'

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
export type InvestigationSettings = { format: 'csv' | 'zeek' | 'zeek-dns'; threshold: string; window: string }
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
  if (format !== 'zeek-dns') params.set('threshold', threshold)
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

const dnsCounts = z.array(z.object({ name: z.string(), records: count }))
const dnsPageSchema = z.object({
  source_index: count, total: count, finding_total: count,
  settings: z.object({
    window_seconds: count, query_rate: count, failures: count, distinct_subdomains: count,
    label_length: count, label_digits: count, low_ttl_seconds: count, changing_addresses: count, txt_queries: count,
  }),
  hosts: dnsCounts, responses: dnsCounts,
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

export function listHistory(search: string, signal: AbortSignal) {
  return request(`${historyBase}?${new URLSearchParams({ q: search })}`, historySchema, signal)
}

export function saveHistory(id: string, signal: AbortSignal) {
  return request(resultPath(id, true), z.object({ id: z.uuid(), saved: z.literal(true) }), signal, { method: 'POST' })
}

export function deleteHistory(id: string, signal: AbortSignal) {
  return request(resultPath(id, true), z.object({ id: z.uuid(), deleted: z.literal(true) }), signal, { method: 'DELETE' })
}
