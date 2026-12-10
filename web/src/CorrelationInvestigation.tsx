import { lazy, Suspense, useEffect, useState } from 'react'
import { loadCorrelation, type CorrelationPage, type CorrelationQuery, type CorrelationView } from './investigationApi'
import { Pagination } from './Pagination'

const CorrelationGraph = lazy(() => import('./CorrelationGraph'))
const initial: CorrelationQuery = {
  view: 'timeline', ip: '', domain: '', protocol: '', type: '', source: '', from: '', to: '', confidence: '', offset: 0,
}
const views: { id: CorrelationView; label: string }[] = [
  { id: 'timeline', label: 'Timeline' }, { id: 'links', label: 'Correlation Explorer' },
  { id: 'hosts', label: 'Host Investigation' }, { id: 'graph', label: 'Evidence Graph' },
]
const typeNames: Record<string, string> = {
  connection: 'Connection', dns_query: 'DNS query', dns_response: 'DNS response', http_request: 'HTTP request',
  port_scan_finding: 'Port-scan indicator', dns_finding: 'DNS finding', http_finding: 'HTTP finding',
  tls_session: 'TLS session', x509_certificate: 'X.509 certificate', tls_finding: 'TLS finding',
  correlation: 'Correlation',
}
const methodNames: Record<string, string> = {
  sensor_capture_uid: 'Scoped UID', uid_conflict: 'Conflicting scoped UID', no_connection_candidate: 'No connection candidate',
  certificate_fuid: 'Certificate file ID', certificate_fingerprint: 'Certificate fingerprint',
  certificate_identifiers: 'Certificate identifiers', endpoint_time_window: 'Endpoint and UTC window', dns_answer_ttl: 'DNS answer and TTL',
}
const basename = (path: string) => path.split('/').at(-1) || path
type Item = CorrelationPage['items'][number]

function sourceReference(event: Item['event'], manifest: CorrelationPage['manifest']) {
  const source = manifest[event.source]
  return `Source ${event.source + 1}${source ? ` (${basename(source.filename)})` : ''}${event.line ? `, line ${event.line}` : ''}`
}

export function CorrelationRows({ data }: { data: CorrelationPage }) {
  return <div className="table-scroll"><table className="correlation-table">
    <thead><tr><th>Time (UTC)</th><th>Event</th><th>Endpoints and details</th><th>Supporting evidence</th></tr></thead>
    <tbody>{data.items.map(({ event, association, context }) => <tr key={`${event.id}-${association?.id ?? 'event'}`}>
      <td className="mono time">{event.time_utc}
        {event.last_utc && <small className="source-time">To {event.last_utc}</small>}
        {event.timestamp && <small className="source-time">Original {event.timestamp}</small>}</td>
      <td>{association ? <>
        <span className={`correlation-confidence ${association.confidence}`}>{association.confidence}</span>
        <small className="source-time">{methodNames[association.method] ?? association.method}</small>
      </> : typeNames[event.type] ?? event.type}</td>
      <td className="http-evidence">{event.origin}{event.responder && ` → ${event.responder}`}
        {event.domain && <small className="source-time">{event.domain}</small>}
        <small className="source-time">{event.detail}</small>
        {(event.origin_port !== null || event.responder_port !== null) &&
          <small className="source-time">Ports {event.origin_port ?? '—'} → {event.responder_port ?? '—'}</small>}
        {event.answers.length > 0 && <small className="source-time">Answers {event.answers.join(', ')} · TTLs {event.ttls_seconds.join(', ')}</small>}
        {(association?.limitation || event.limitation) && <small className="source-time">{association?.limitation || event.limitation}</small>}
        {event.benign && <small className="source-time">Possible benign explanation · {event.benign}</small>}</td>
      <td className="http-evidence">{sourceReference(event, data.manifest)}
        <small className="source-time">Event {event.id + 1}</small>
        {event.uid && <small className="source-time">UID {event.uid}</small>}
        {event.supporting_lines.length > 0 && <small className="source-time">Sample lines {event.supporting_lines.join(', ')}</small>}
        {association && <>
          <small className="source-time">{association.candidate_count} candidate{association.candidate_count === 1 ? '' : 's'}</small>
          {association.references.map(ref => <small key={ref.id} className="source-time">
            {sourceReference(ref, data.manifest)}{ref.domain && ` · ${ref.domain}`}
          </small>)}
        </>}
        {!association && context.length > 0 && <small className="source-time">Related association IDs {context.map(id => id + 1).join(', ')}</small>}
        {association && <small className="source-time">Association ID {association.id + 1}</small>}
      </td>
    </tr>)}</tbody>
  </table></div>
}

export function CorrelationInvestigation({ job, archived }: { job: string; archived: boolean }) {
  const [draft, setDraft] = useState(initial)
  const [query, setQuery] = useState(initial)
  const [data, setData] = useState<CorrelationPage>()
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    const controller = new AbortController()
    loadCorrelation(job, query, controller.signal, archived).then(
      result => { if (!controller.signal.aborted) { setData(result); setLoading(false) } },
      (error: unknown) => {
        if (!controller.signal.aborted) {
          setError(error instanceof Error ? error.message : 'Could not open correlation results.')
          setLoading(false)
        }
      },
    )
    return () => controller.abort()
  }, [job, archived, query])

  function load(next: CorrelationQuery) {
    setError('')
    setLoading(true)
    setQuery(next)
  }

  function change<K extends keyof CorrelationQuery>(key: K, value: CorrelationQuery[K]) {
    setDraft(current => ({ ...current, [key]: value }))
  }

  return <>
    <div className="correlation-views" aria-label="Correlation views">
      {views.map(view => <button key={view.id} className={`button ${query.view === view.id ? 'primary-button' : ''}`}
        type="button" aria-pressed={query.view === view.id} onClick={() => {
          const next = { ...draft, view: view.id, confidence: '', type: '', offset: 0 }
          setDraft(next)
          load(next)
        }}>{view.label}</button>)}
    </div>
    {data && <section className="panel">
      <div className="panel-heading"><h2>Evidence sources</h2>
        <p>{data.counts.exact} exact · {data.counts.inferred} inferred · {data.counts.ambiguous} ambiguous · {data.counts.unmatched} unmatched</p>
        <p>{data.methodology} Window {data.window_seconds} s.</p>
      </div>
      <div className="table-scroll"><table><thead><tr><th>Source</th><th>File</th><th>Log type</th><th>Sensor</th><th>Capture</th></tr></thead>
        <tbody>{data.manifest.map(source => <tr key={source.source}><td>{source.source + 1}</td>
          <td>{basename(source.filename)}</td><td>{source.format}</td><td>{source.sensor}</td><td>{source.capture}</td></tr>)}</tbody>
      </table></div>
      {data.warnings.length > 0 && <ul className="notices">{data.warnings.map(warning => <li key={warning}>{warning}</li>)}</ul>}
    </section>}
    <form className="panel history-toolbar correlation-filters" onSubmit={event => {
      event.preventDefault(); load({ ...draft, offset: 0 })
    }}>
      <label>IP address<input type="search" maxLength={253} value={draft.ip} onChange={event => change('ip', event.target.value)} /></label>
      <label>Domain<input type="search" maxLength={253} value={draft.domain} onChange={event => change('domain', event.target.value)} /></label>
      <div><label htmlFor="correlation-protocol">Protocol</label>
        <select id="correlation-protocol" value={draft.protocol} onChange={event => change('protocol', event.target.value)}>
          <option value="">All protocols</option>{data?.protocols.map(protocol => <option key={protocol}>{protocol}</option>)}</select></div>
      {query.view !== 'links' && <div><label htmlFor="correlation-event-type">Event type</label>
        <select id="correlation-event-type" value={draft.type} onChange={event => change('type', event.target.value)}>
          <option value="">All event types</option>{data?.types.map(type => <option key={type} value={type}>{typeNames[type] ?? type}</option>)}</select></div>}
      <div><label htmlFor="correlation-source">Evidence source</label>
        <select id="correlation-source" value={draft.source} onChange={event => change('source', event.target.value)}>
          <option value="">All sources</option>{data?.manifest.map(source => <option key={source.source} value={source.source}>
            {source.source + 1} · {basename(source.filename)}
          </option>)}</select></div>
      <label>From UTC<input type="text" placeholder="YYYY-MM-DDTHH:MM:SSZ" maxLength={30} value={draft.from}
        onChange={event => change('from', event.target.value)} /></label>
      <label>To UTC<input type="text" placeholder="YYYY-MM-DDTHH:MM:SSZ" maxLength={30} value={draft.to}
        onChange={event => change('to', event.target.value)} /></label>
      {(query.view === 'links' || query.view === 'graph') && <div><label htmlFor="correlation-confidence">Confidence</label>
        <select id="correlation-confidence" value={draft.confidence} onChange={event => change('confidence', event.target.value)}>
          <option value="">All confidence categories</option><option value="exact">Exact</option>
          <option value="inferred">Inferred</option><option value="ambiguous">Ambiguous</option>
          {query.view === 'links' ? <option value="unmatched">Unmatched</option> : <option value="observed">Observed</option>}
        </select></div>}
      <div className="correlation-views"><button className="button primary-button" type="submit">Apply filters</button>
        <button type="button" className="button" onClick={() => {
          const next = { ...initial, view: query.view }; setDraft(next); load(next)
        }}>Clear filters</button></div>
    </form>
    {loading && <p className="panel status-panel" role="status">Loading correlation results…</p>}
    {error && <p className="panel status-panel" role="alert">{error}</p>}
    {data && !loading && !error && <>
      {query.view === 'hosts' && <section className="panel">
        <div className="panel-heading"><h2>Host activity</h2><p>Up to 12 addresses by event count. Select an address to narrow the view.</p></div>
        <div className="status-panel correlation-views">{data.hosts.map(host => <button className="button" type="button" key={host.name}
          onClick={() => {
            const next = { ...draft, ip: host.name, offset: 0 }; setDraft(next); load(next)
          }}>{host.name} · {host.records}</button>)}</div>
      </section>}
      {data.graph ? <Suspense fallback={<p role="status">Loading evidence graph…</p>}>
        <CorrelationGraph key={JSON.stringify(query)} graph={data.graph} />
      </Suspense> : <section className="panel">
        <div className="panel-heading"><h2>{query.view === 'links' ? 'Associations and unmatched records' : 'UTC event timeline'}</h2>
          <p>{data.total} entries · {data.limitations}</p></div>
        {data.items.length > 0 ? <CorrelationRows data={data} /> : <p className="status-panel">No results match these filters.</p>}
      </section>}
      <Pagination label={data.graph ? 'relationships' : 'entries'} start={data.offset}
        count={data.graph?.edges.length ?? data.items.length} total={data.total} onPage={offset => load({ ...query, offset })} />
    </>}
  </>
}
