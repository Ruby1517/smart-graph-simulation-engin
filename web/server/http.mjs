import { add, display, mostCommon, offset, pageSize, ProtocolPageError } from './protocolPage.mjs'

function bodyStats() {
  return { bytes: 0n, known: 0, missing: 0, zero: 0 }
}

function countBody(stats, value) {
  if (value === null) {
    stats.missing++
  } else {
    stats.known++
    const bytes = BigInt(value)
    if (bytes === 0n) stats.zero++
    stats.bytes += bytes
  }
}

function preview(row) {
  const copy = { ...row }
  for (const field of ['uid', 'method', 'host', 'domain', 'uri', 'referrer', 'user_agent']) {
    copy[field] = display(copy[field])
  }
  copy.request_mime_types = row.request_mime_types.slice(0, 5).map(display)
  copy.response_mime_types = row.response_mime_types.slice(0, 5).map(display)
  return copy
}

export function httpPage(http, params) {
  if (!http) return null
  const domain = (params.get('domain') ?? '').trim().toLowerCase()
  const uri = (params.get('uri') ?? '').trim()
  if (domain.length > 253 || uri.length > 512 ||
      ['domain', 'uri', 'offset', 'findingOffset'].some(key => params.getAll(key).length > 1)) {
    throw new ProtocolPageError('Use a domain filter up to 253 characters and a URI filter up to 512, with each parameter supplied once.')
  }
  const rows = http.observations.filter(row => row.domain.includes(domain) && row.uri.includes(uri))
  const findings = http.findings.filter(finding => finding.target.includes(domain) && finding.uri.includes(uri))
  const start = offset(params.get('offset'), rows.length, 'HTTP')
  const findingStart = offset(params.get('findingOffset'), findings.length, 'HTTP')
  const counts = {
    methods: new Map(), statuses: new Map(), agents: new Map(), domains: new Map(),
    uris: new Map(), hosts: new Map(),
  }
  const minutes = new Map()
  const request = bodyStats()
  const response = bodyStats()
  for (const row of rows) {
    add(counts.methods, row.method || 'Unavailable')
    add(counts.statuses, row.status_code === null ? 'Unavailable' : String(row.status_code))
    if (row.user_agent) add(counts.agents, row.user_agent)
    if (row.domain) add(counts.domains, row.domain)
    if (row.uri) add(counts.uris, row.uri)
    add(counts.hosts, row.source_ip)
    add(minutes, row.time_utc.slice(0, 16) + ':00Z')
    countBody(request, row.request_body_bytes)
    countBody(response, row.response_body_bytes)
  }
  return {
    source_index: http.source_index, total: rows.length, finding_total: findings.length,
    settings: http.settings, limitations: http.limitations,
    request: { ...request, bytes: String(request.bytes) }, response: { ...response, bytes: String(response.bytes) },
    distributions: Object.fromEntries(Object.entries(counts).map(([key, values]) => [key, mostCommon(values)])),
    minutes: [...minutes].slice(-pageSize).map(([minute_utc, records]) => ({ minute_utc, records })),
    observations: rows.slice(start, start + pageSize).map(preview),
    findings: findings.slice(findingStart, findingStart + pageSize).map(finding => ({
      ...finding, target: display(finding.target), uri: display(finding.uri), user_agent: display(finding.user_agent),
    })),
  }
}
