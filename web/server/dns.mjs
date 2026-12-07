const pageSize = 20
const summarySize = 12

export class DnsRequestError extends Error {}

function offset(value, total) {
  if (value === null) return 0
  if (!/^\d{1,10}$/.test(value) || Number(value) > total) {
    throw new DnsRequestError('Invalid DNS page offset.')
  }
  return Number(value)
}

function add(counts, key) {
  counts.set(key, (counts.get(key) ?? 0) + 1)
}

function mostCommon(counts) {
  return [...counts].sort(([a, n], [b, m]) => m - n || a.localeCompare(b)).slice(0, summarySize)
    .map(([name, records]) => ({ name, records }))
}

export function dnsPage(dns, params) {
  if (!dns) return null
  const query = (params.get('q') ?? '').trim().toLowerCase().replace(/\.$/, '')
  if (query.length > 253 || ['q', 'offset', 'findingOffset'].some(key => params.getAll(key).length > 1)) {
    throw new DnsRequestError('Use a domain filter of at most 253 characters and supply each page offset once.')
  }
  const includes = domain => domain.includes(query)
  const rows = dns.observations.filter(row => includes(row.domain))
  const findings = dns.findings.filter(finding => includes(finding.domain))
  const start = offset(params.get('offset'), rows.length)
  const findingStart = offset(params.get('findingOffset'), findings.length)
  const hosts = new Map()
  const responses = new Map()
  for (const row of rows) {
    add(hosts, row.source_ip)
    add(responses, row.response_code)
  }

  // The downloadable report retains the complete answer vectors and original strings.
  const display = value => value.length > 253 ? value.slice(0, 252) + '…' : value
  return {
    source_index: dns.source_index,
    total: rows.length,
    finding_total: findings.length,
    settings: dns.settings,
    hosts: mostCommon(hosts).map(entry => ({ ...entry, name: display(entry.name) })),
    responses: mostCommon(responses).map(entry => ({ ...entry, name: display(entry.name) })),
    observations: rows.slice(start, start + pageSize).map(row => ({
      ...row, query: display(row.query), domain: display(row.domain),
      query_type: display(row.query_type), response_code: display(row.response_code),
      answers: row.answers.slice(0, 5).map(display), ttls_seconds: row.ttls_seconds.slice(0, 5),
    })),
    findings: findings.slice(findingStart, findingStart + pageSize).map(finding => ({
      ...finding, domain: display(finding.domain),
    })),
  }
}
