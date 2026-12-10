import { add, display, mostCommon, offset, pageSize, ProtocolPageError } from './protocolPage.mjs'

export function dnsPage(dns, params) {
  if (!dns) return null
  const query = (params.get('q') ?? '').trim().toLowerCase().replace(/\.$/, '')
  if (query.length > 253 || ['q', 'offset', 'findingOffset'].some(key => params.getAll(key).length > 1)) {
    throw new ProtocolPageError('Use a domain filter of at most 253 characters and supply each page offset once.')
  }
  const includes = domain => domain.includes(query)
  const rows = dns.observations.filter(row => includes(row.domain))
  const findings = dns.findings.filter(finding => includes(finding.domain))
  const start = offset(params.get('offset'), rows.length, 'DNS')
  const findingStart = offset(params.get('findingOffset'), findings.length, 'DNS')
  const hosts = new Map()
  const responses = new Map()
  for (const row of rows) {
    add(hosts, row.source_ip)
    add(responses, row.response_code)
  }

  // The downloadable report retains the complete answer vectors and original strings.
  return {
    source_index: dns.source_index,
    total: rows.length,
    finding_total: findings.length,
    settings: dns.settings,
    hosts: mostCommon(hosts),
    responses: mostCommon(responses),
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
