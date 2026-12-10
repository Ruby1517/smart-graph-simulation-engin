import { add, display, mostCommon, offset, pageSize, ProtocolPageError } from './protocolPage.mjs'

function utcKey(value) {
  if (!value) return ''
  const match = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$/.exec(value)
  if (!match || !Number.isFinite(Date.parse(value)) || new Date(value).toISOString().slice(0, 19) !== match[1]) {
    throw new ProtocolPageError('Use UTC timestamps in the form YYYY-MM-DDTHH:MM:SS[.fraction]Z.')
  }
  return match[1] + '.' + (match[2] || '').padEnd(9, '0')
}

function brief(event) {
  return {
    ...event,
    detail: display(event.detail), domain: display(event.domain), uid: display(event.uid),
    timestamp: display(event.timestamp), protocol: display(event.protocol), transport: display(event.transport),
    answers: event.answers.slice(0, 5).map(display),
    ttls_seconds: event.ttls_seconds.slice(0, 5),
  }
}

export function correlationPage(result, params) {
  if (!result) return null
  const keys = ['view', 'ip', 'domain', 'protocol', 'type', 'source', 'from', 'to', 'confidence', 'offset']
  if ([...params.keys()].some(key => !keys.includes(key)) || keys.some(key => params.getAll(key).length > 1) ||
      keys.some(key => (params.get(key)?.length ?? 0) > 253)) {
    throw new ProtocolPageError('Each supported correlation filter may be supplied once, up to 253 characters.')
  }
  const view = params.get('view') || 'timeline'
  if (!['timeline', 'links', 'hosts', 'graph'].includes(view)) throw new ProtocolPageError('Unknown correlation view.')
  const ip = (params.get('ip') || '').trim().toLowerCase()
  const domain = (params.get('domain') || '').trim().toLowerCase()
  const protocol = (params.get('protocol') || '').trim().toUpperCase()
  const type = params.get('type') || ''
  const confidence = params.get('confidence') || ''
  const source = params.get('source') || ''
  if (source && (!/^\d+$/.test(source) || Number(source) >= result.manifest.length)) {
    throw new ProtocolPageError('Unknown evidence source.')
  }
  const from = utcKey(params.get('from'))
  const to = utcKey(params.get('to'))
  if (from && to && from > to) throw new ProtocolPageError('The UTC range is reversed.')
  const accepted = result.events.map(event => {
    if (ip && event.origin.toLowerCase() !== ip && event.responder.toLowerCase() !== ip &&
        !event.answers.some(answer => answer.toLowerCase() === ip)) return false
    if (domain && !event.domain.toLowerCase().includes(domain)) return false
    if (protocol && event.protocol.toUpperCase() !== protocol && event.transport.toUpperCase() !== protocol) return false
    return !source || Number(source) === event.source
  })
  const timeMatches = event => {
    if (!from && !to) return true
    // Engine UTC timestamps are already validated. Pad fractions for lexical nanosecond comparisons.
    const time = event.time_utc.slice(0, 19) + '.' + event.time_utc.slice(20, -1).padEnd(9, '0')
    return (!from || time >= from) && (!to || time <= to)
  }
  const eventMatches = event => accepted[event.id] && timeMatches(event) && (!type || type === event.type)
  const associationMatches = link => {
    const anchor = result.events[link.anchor]
    return (!confidence || confidence === link.confidence) && (!type || type === 'correlation') && timeMatches(anchor) &&
      (accepted[link.anchor] || link.candidates.some(id => accepted[id]))
  }
  const sampleContext = new Map(result.correlated_findings.map(item => [item.finding, item.association_samples]))
  const linkDetails = link => ({
    ...link, event: brief(result.events[link.anchor]), references: link.candidates.map(id => brief(result.events[id])),
  })
  const hosts = new Map()
  const protocols = new Set()
  const types = new Set()
  for (const event of result.events) {
    if (event.protocol) protocols.add(display(event.protocol))
    types.add(event.type)
    if (view === 'hosts' && eventMatches(event)) {
      if (event.origin) add(hosts, event.origin)
      if (event.responder && event.responder !== event.origin) add(hosts, event.responder)
    }
  }
  types.add('correlation')
  const meta = {
    manifest: result.manifest, counts: result.counts, window_seconds: result.window_seconds,
    methodology: result.methodology, limitations: result.limitations, warnings: result.warnings,
    protocols: [...protocols].sort().slice(0, 30), types: [...types].sort(),
    hosts: mostCommon(hosts),
  }
  let entries
  if (view === 'links') entries = result.associations.filter(associationMatches)
  else if (view === 'graph') entries = result.graph.edges.filter(edge => {
    const event = result.events[edge.event]
    const peers = [result.graph.nodes[edge.from], result.graph.nodes[edge.to]]
    return timeMatches(event) && (!type || event.type === type || (type === 'correlation' && edge.confidence !== 'observed')) &&
      (!confidence || edge.confidence === confidence) &&
      (accepted[event.id] || peers.some(node => ['connection', 'dns_query', 'dns_response', 'http_request', 'tls_session', 'x509_certificate', 'finding'].includes(node.type) && accepted[node.event]) ||
        (ip && !domain && !protocol && !source && peers.some(node => node.type === 'host' && node.label.toLowerCase() === ip)))
  })
  else entries = result.timeline.filter(entry => {
    if (entry.association === null) return !confidence && eventMatches(result.events[entry.event])
    return view === 'timeline' && associationMatches(result.associations[entry.association])
  })
  const fromIndex = offset(params.get('offset'), entries.length, 'correlation')
  const slice = entries.slice(fromIndex, fromIndex + pageSize)
  if (view === 'graph') {
    const nodes = new Set(slice.flatMap(edge => [edge.from, edge.to]))
    return { ...meta, total: entries.length, offset: fromIndex, items: [], graph: {
      nodes: [...nodes].map(id => {
        const node = result.graph.nodes[id]
        return { ...node, label: display(node.label) }
      }), edges: slice,
    } }
  }
  const items = slice.map(entry => {
    if (view === 'links') return { event: brief(result.events[entry.anchor]), association: linkDetails(entry), context: [] }
    const event = result.events[entry.event]
    return {
      event: brief(event),
      association: entry.association === null ? null : linkDetails(result.associations[entry.association]),
      context: sampleContext.get(event.id)?.slice(0, 8) ?? [],
    }
  })
  return { ...meta, total: entries.length, offset: fromIndex, items, graph: null }
}
