import { z } from 'zod'

const count = z.int().nonnegative()
const port = count.max(65535)
const utc = z.iso.datetime()
const text = z.string().min(1)
const notice = z.object({ code: text, message: text })
const pair = { source_ip: text, destination_ip: text }

export const alertSchema = z.object({
  ...pair,
  distinct_ports: count,
  first_seen: text,
  last_seen: text,
  first_seen_utc: utc.optional(),
  last_seen_utc: utc.optional(),
})

export const reportSchema = z.object({
  schema_version: z.literal(1),
  generated_at_utc: utc,
  timestamp_policy: z.object({
    detection_timezone: z.literal('UTC'),
    csv_naive_timezone: z.literal('UTC'),
    zeek_time_basis: z.literal('unix_epoch_seconds'),
    fractional_precision_digits: z.literal(9),
  }).optional(),
  analysis_settings: z.object({ port_threshold: count, window_seconds: count }).optional(),
  evidence: z.object({
    total_imported_records: count,
    sources: z.array(z.object({
      filename: text,
      sha256: z.string().regex(/^[a-f0-9]{64}$/i),
      imported_records: count,
      integrity_warnings: z.array(notice),
      snapshot: z.object({
        id: text,
        size_bytes: count,
        capture_started_at_utc: utc,
        capture_finished_at_utc: utc,
      }).nullable(),
    })),
  }),
  traffic: z.object({
    total_records: count,
    total_bytes: count,
    protocol_counts: z.record(text, count),
    source_ip_counts: z.record(text, count),
    destination_port_counts: z.array(z.object({ port, records: count })),
  }),
  port_scan_alerts: z.array(alertSchema),
  tls: z.object({ total_records: count }).optional(),
  certificates: z.object({ total_records: count }).optional(),
  correlation: z.object({ total_events: count }).optional(),
  dns: z.object({ total_records: count }).optional(),
  http: z.object({ total_records: count }).optional(),
  geography: z.object({
    status: z.literal('unknown').optional(),
    coordinates_are_synthetic: z.boolean(),
    unmapped_records: count,
    traffic_summaries: z.array(z.object({ ...pair, records: count, bytes: count })),
  }),
  data_quality_warnings: z.array(notice),
  forensic_limitations: z.array(notice),
})

export type Report = z.infer<typeof reportSchema>

const coordinates = z.tuple([z.number().min(-180).max(180), z.number().min(-90).max(90)])
const feature = z.literal('Feature')
const collection = z.literal('FeatureCollection')
const pointsSchema = z.object({
  type: collection,
  features: z.array(z.object({
    type: feature,
    geometry: z.object({ type: z.literal('Point'), coordinates }),
    properties: z.object({ ip: text, country: z.string(), city: z.string() }),
  })),
})
const linesSchema = z.object({
  type: collection,
  features: z.array(z.object({
    type: feature,
    geometry: z.object({ type: z.literal('LineString'), coordinates: z.array(coordinates).min(2) }),
    properties: z.object({ sourceIP: text, destinationIP: text, protocol: text, bytes: count }),
  })),
})

export type Geography = { points: z.infer<typeof pointsSchema>; lines: z.infer<typeof linesSchema> }

async function fetchLocal<T>(filename: string, schema: z.ZodType<T>, signal: AbortSignal) {
  const response = await fetch(`${import.meta.env.BASE_URL}data/${filename}`, {
    signal,
    cache: 'no-store',
  })
  if (!response.ok) throw new Error(`${filename} returned HTTP ${response.status}.`)
  let value: unknown
  try {
    value = await response.json()
  } catch {
    throw new Error(`${filename} is missing or does not contain valid JSON.`)
  }
  const result = schema.safeParse(value)
  if (!result.success) {
    const field = result.error.issues[0]?.path.join('.')
    throw new Error(`${filename} has an unsupported structure${field ? ` at ${field}` : ''}.`)
  }
  return result.data
}

export function loadReport(signal: AbortSignal) {
  return fetchLocal('investigation_report.json', reportSchema, signal)
}

const pairKey = (source: string, destination: string) => JSON.stringify([source, destination])

export function checkGeography(geography: Geography, report: Report) {
  const points = new Map(geography.points.features.map(point => [
    point.properties.ip, point.geometry.coordinates,
  ]))
  const lines = new Map<string, { records: number; bytes: number }>()
  for (const line of geography.lines.features) {
    const { sourceIP, destinationIP, bytes } = line.properties
    const coords = line.geometry.coordinates
    const at = (coordinate: number[], ip: string) => coordinate.every((value, i) => points.get(ip)?.[i] === value)
    if (!at(coords[0], sourceIP) || !at(coords[coords.length - 1], destinationIP)) {
      throw new Error('The communication lines and locations have different endpoints. Refresh both GeoJSON files.')
    }
    const key = pairKey(sourceIP, destinationIP)
    const totals = lines.get(key) ?? { records: 0, bytes: 0 }
    totals.records++
    totals.bytes += bytes
    lines.set(key, totals)
  }
  const summaries = report.geography.traffic_summaries
  if (lines.size !== summaries.length || summaries.some(summary => {
    const matched = lines.get(pairKey(summary.source_ip, summary.destination_ip))
    return matched?.records !== summary.records || matched?.bytes !== summary.bytes
  })) {
    throw new Error('The GeoJSON lines do not match this report. Refresh the files from the same demo run.')
  }
  return geography
}

export async function loadGeography(report: Report, signal: AbortSignal) {
  const [points, lines] = await Promise.all([
    fetchLocal('network_locations.geojson', pointsSchema, signal),
    fetchLocal('network_communications.geojson', linesSchema, signal),
  ])
  return checkGeography({ points, lines }, report)
}

export function relationships(report: Report) {
  const nodes = new Set(Object.keys(report.traffic.source_ip_counts))
  const observed = report.geography.traffic_summaries
  const pairs = new Set(observed.map(item => pairKey(item.source_ip, item.destination_ip)))
  const alertOnly = report.port_scan_alerts.filter(item => !pairs.has(pairKey(item.source_ip, item.destination_ip)))
  for (const item of [...observed, ...report.port_scan_alerts]) {
    nodes.add(item.source_ip)
    nodes.add(item.destination_ip)
  }
  return { nodes: [...nodes].sort(), observed, alertOnly }
}
