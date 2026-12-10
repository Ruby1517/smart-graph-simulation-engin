import { display, mostCommon, offset, pageSize, ProtocolPageError } from './protocolPage.mjs'

const refKey = ref => `${ref.source}/${ref.line}`
const sessionText = ['timestamp', 'uid', 'version', 'cipher', 'server_name', 'server_name_key', 'issuer', 'subject', 'validation', 'ja3', 'ja4']
const certificateText = ['timestamp', 'uid', 'fuid', 'fingerprint', 'issuer', 'subject', 'serial', 'key_type',
  'key_algorithm', 'signature_algorithm', 'curve', 'exponent', 'validation', 'not_before', 'not_after']
const preview = (record, fields, lists) => ({
  ...record,
  ...Object.fromEntries(fields.map(field => [field, display(record[field])])),
  ...Object.fromEntries(lists.map(field => [field, record[field].slice(0, 5).map(display)])),
})
const countGroups = counts => Object.fromEntries(Object.entries(counts ?? {})
  .map(([kind, entries]) => [kind, mostCommon(new Map(Object.entries(entries)))]))

function correlationContext(correlation, sessions) {
  if (!correlation || !sessions.length) return []
  const wanted = new Set(sessions.map(refKey))
  const anchors = new Map()
  for (const event of correlation.events) {
    if (event.type === 'tls_session' && wanted.has(refKey(event))) anchors.set(event.id, refKey(event))
  }
  const connections = new Map()
  const rows = []
  const summarize = event => ({
    source: event.source, line: event.line, domain: display(event.domain), time_utc: event.time_utc, uid: display(event.uid),
  })
  function append(session, association) {
    rows.push({
      session, method: association.method, confidence: association.confidence, limitation: association.limitation,
      references: association.candidates.map(id => summarize(correlation.events[id])),
    })
  }
  for (const item of correlation.associations) {
    const session = anchors.get(item.anchor)
    if (!session || item.method.startsWith('certificate_')) continue
    append(session, item)
    if (item.confidence === 'exact' && item.method === 'sensor_capture_uid') {
      const connection = item.candidates[0]
      const users = connections.get(connection) ?? []
      users.push(session)
      connections.set(connection, users)
    }
  }
  for (const item of correlation.associations) {
    if (item.method !== 'dns_answer_ttl') continue
    for (const session of connections.get(item.anchor) ?? []) append(session, item)
  }
  return rows
}

export function tlsPage(result, params) {
  const { tls, certificates, correlation } = result
  if (!tls && !certificates) return null
  const keys = ['view', 'q', 'offset']
  const query = (params.get('q') ?? '').trim().toLowerCase()
  const view = params.get('view') || 'sessions'
  if (query.length > 253 || [...params.keys()].some(key => !keys.includes(key)) ||
      keys.some(key => params.getAll(key).length > 1) || !['sessions', 'certificates', 'findings'].includes(view)) {
    throw new ProtocolPageError('Use a supported TLS view and a search of at most 253 characters.')
  }
  const sessions = (tls?.sessions ?? []).filter(row => row.server_name_key.includes(query))
  const selectedSessions = query ? new Set(sessions.map(refKey)) : undefined
  const links = (tls?.certificate_links ?? []).filter(link => !selectedSessions || selectedSessions.has(refKey(link.session)))
  const selectedCertificates = query ? new Set(links.flatMap(link => link.references.map(refKey))) : undefined
  const certs = (certificates?.observations ?? []).filter(row => !query || selectedCertificates.has(refKey(row)) ||
    [row.subject, row.issuer, row.fingerprint, row.fuid, ...row.san_dns].some(value => value.toLowerCase().includes(query)))
  const findings = (tls?.findings ?? []).filter(row => !selectedSessions || row.references.some(ref => selectedSessions.has(refKey(ref))))
  const rows = view === 'certificates' ? certs : view === 'findings' ? findings : sessions
  const start = offset(params.get('offset'), rows.length, 'TLS')
  const page = rows.slice(start, start + pageSize)
  const keysOnPage = new Set(view === 'sessions' ? page.map(refKey) : [])
  const pageLinks = []
  const linkCounts = new Map()
  for (const link of links) {
    const key = refKey(link.session)
    if (!keysOnPage.has(key)) continue
    const count = linkCounts.get(key) ?? 0
    if (count < 8) pageLinks.push(link)
    linkCounts.set(key, count + 1)
  }
  return {
    total: rows.length, offset: start, session_count: sessions.length, certificate_count: certs.length,
    finding_count: findings.length, statistics: countGroups(tls?.statistics ?? { issuers: certificates?.issuer_counts ?? {} }),
    limitations: tls?.limitations ?? certificates.limitations,
    sessions: view === 'sessions' ? page.map(row => preview(row, sessionText,
      ['cert_chain_fuids', 'cert_chain_fps', 'client_cert_chain_fuids', 'client_cert_chain_fps'])) : [],
    certificates: view === 'certificates' ? page.map(row => preview(row, certificateText,
      ['san_dns', 'san_ip', 'san_uri', 'san_email'])) : [],
    findings: view === 'findings' ? page.map(finding => ({ ...finding, entity: display(finding.entity) })) : [],
    links: pageLinks, context: correlationContext(correlation, view === 'sessions' ? page : []),
  }
}
