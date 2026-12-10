import { useEffect, useState } from 'react'
import { loadHttp, type HttpPage, type HttpQuery } from './investigationApi'
import { Pagination } from './Pagination'

const ruleNames: Record<string, string> = {
  high_request_rate: 'High HTTP request rate',
  repeated_http_errors: 'Repeated HTTP errors',
  rare_user_agent: 'Rare User-Agent',
  repeated_resource: 'Repeated resource requests',
  periodic_requests: 'Periodic requests',
  large_request_body: 'Large request body',
  distinct_uri_paths: 'Many distinct URI paths',
}

type DistributionRow = HttpPage['distributions']['methods'][number]

function Distribution({ title, rows, chart }: { title: string; rows: DistributionRow[]; chart?: boolean }) {
  const max = Math.max(1, ...rows.map(row => row.records))
  return <section className="panel">
    <div className="panel-heading"><h2>{title}</h2></div>
    {rows.length > 0 ? <div className="table-scroll"><table>
      <thead><tr><th>Value</th><th>Records</th>{chart && <th>Relative frequency</th>}</tr></thead>
      <tbody>{rows.map((row, index) => <tr key={index}>
        <td className="http-evidence">{row.name}</td><td>{row.records}</td>
        {chart && <td><meter max={max} value={row.records} aria-label={`${row.name} relative frequency`} /></td>}
      </tr>)}</tbody>
    </table></div> : <p className="status-panel">No values to display.</p>}
  </section>
}

function BodySummary({ label, stats }: { label: string; stats: HttpPage['request'] }) {
  return <div><strong>{label}</strong><p>{stats.bytes} bytes observed</p>
    <p className="muted">{stats.known} known · {stats.zero} zero · {stats.missing} unavailable</p></div>
}

export function HttpResults({ data, source, query, onPage }: {
  data: HttpPage; source?: string; query: HttpQuery; onPage: (query: HttpQuery) => void
}) {
  const { distributions } = data
  return <>
    <section className="panel">
      <div className="panel-heading"><h2>HTTP overview</h2><p>{data.total} observations in the current view.</p></div>
      <div className="overview-grid status-panel">
        <BodySummary label="Request bodies" stats={data.request} />
        <BodySummary label="Response bodies" stats={data.response} />
      </div>
    </section>
    <div className="overview-grid">
      <Distribution title="HTTP methods" rows={distributions.methods} chart />
      <Distribution title="HTTP status codes" rows={distributions.statuses} chart />
      <Distribution title="User-Agent profile" rows={distributions.agents} />
      <Distribution title="Originator activity" rows={distributions.hosts} />
      <Distribution title="Most contacted domains" rows={distributions.domains} />
      <Distribution title="Most requested URIs" rows={distributions.uris} />
    </div>
    <Distribution title="Requests per UTC minute (latest 20 observed minutes)"
      rows={data.minutes.map(row => ({ name: row.minute_utc, records: row.records }))} chart />
    <section className="panel">
      <div className="panel-heading"><h2>UTC timeline</h2>
        <p>Line numbers refer to {source || 'the captured HTTP evidence'}. Full field values are available in the JSON export.</p>
      </div>
      {data.observations.length > 0 ? <div className="table-scroll"><table>
        <thead><tr><th>UTC / original time</th><th>Endpoints</th><th>Request and status</th><th>Observed body bytes</th><th>Evidence</th></tr></thead>
        <tbody>{data.observations.map(row => <tr key={row.line}>
          <td className="mono time">{row.time_utc}<small className="source-time">{row.timestamp}</small></td>
          <td className="mono">{row.source_ip} → {row.destination_ip || 'Unavailable'}
            <small className="source-time">Ports {row.source_port ?? '—'} → {row.destination_port ?? '—'}</small></td>
          <td className="http-evidence">{row.method || 'Unavailable'} {row.host} {row.uri}
            <small className="source-time">Status {row.status_code ?? 'Unavailable'}</small>
            {row.user_agent && <small className="source-time">User-Agent {row.user_agent}</small>}
            {row.referrer && <small className="source-time">Referrer {row.referrer}</small>}</td>
          <td className="http-evidence">{row.request_body_bytes ?? 'Unavailable'} → {row.response_body_bytes ?? 'Unavailable'}
            {(row.request_mime_types.length > 0 || row.response_mime_types.length > 0) &&
              <small className="source-time">{row.request_mime_types.join(', ') || '—'} → {row.response_mime_types.join(', ') || '—'}</small>}</td>
          <td className="http-evidence">Line {row.line}<small className="source-time">UID {row.uid || 'Unavailable'}</small></td>
        </tr>)}</tbody>
      </table></div> : <p className="status-panel">No matching HTTP observations.</p>}
      <Pagination label="observations" start={query.offset} count={data.observations.length} total={data.total}
        onPage={offset => onPage({ ...query, offset })} />
    </section>
    <section className="panel">
      <div className="panel-heading"><h2>HTTP behavioral indicators</h2>
        <p>{data.finding_total} findings. Inclusive UTC window {data.settings.window_seconds} s · Period tolerance {data.settings.period_tolerance_ms} ms.</p>
        <p>{data.limitations} Clear filters to include findings without a matching domain or URI.</p>
      </div>
      {data.findings.length > 0 && <ul className="history-list">{data.findings.map((finding, index) => <li key={query.findingOffset + index}>
        <h3>{ruleNames[finding.rule] ?? finding.rule}</h3>
        <p className="http-evidence">{[finding.source_ip, finding.target, finding.uri, finding.user_agent].filter(Boolean).join(' · ')}</p>
        <p>{finding.value} {finding.metric} · Threshold {finding.comparison === 'at_most' ? '≤' : '≥'} {finding.threshold}</p>
        <p className="muted">{finding.first_seen_utc} to {finding.last_seen_utc} · Sample lines {finding.lines.join(', ')}</p>
        <p>{finding.limitation}</p><p>{finding.benign_explanation}</p>
      </li>)}</ul>}
      <Pagination label="findings" start={query.findingOffset} count={data.findings.length} total={data.finding_total}
        onPage={findingOffset => onPage({ ...query, findingOffset })} />
    </section>
  </>
}

export function HttpInvestigation({ job, archived, source }: { job: string; archived: boolean; source?: string }) {
  const [domain, setDomain] = useState('')
  const [uri, setUri] = useState('')
  const [query, setQuery] = useState<HttpQuery>({ domain: '', uri: '', offset: 0, findingOffset: 0 })
  const [state, setState] = useState<{ data?: HttpPage; error?: string }>({})

  useEffect(() => {
    const controller = new AbortController()
    loadHttp(job, query, controller.signal, archived).then(
      data => { if (!controller.signal.aborted) setState({ data }) },
      (error: unknown) => {
        if (!controller.signal.aborted) setState({ error: error instanceof Error ? error.message : 'Could not open HTTP results.' })
      },
    )
    return () => controller.abort()
  }, [job, archived, query])

  function load(next: HttpQuery) {
    setState({})
    setQuery(next)
  }

  return <>
    <form className="panel history-toolbar" onSubmit={event => {
      event.preventDefault()
      load({ domain, uri, offset: 0, findingOffset: 0 })
    }}>
      <label htmlFor="http-domain">Filter by domain</label>
      <input id="http-domain" type="search" maxLength={253} value={domain} onChange={event => setDomain(event.target.value)} />
      <label htmlFor="http-uri">Filter by URI</label>
      <input id="http-uri" type="search" maxLength={512} value={uri} onChange={event => setUri(event.target.value)} />
      <button className="button" type="submit">Filter</button>
    </form>
    {state.error && <p className="panel status-panel" role="alert">{state.error}</p>}
    {!state.data && !state.error && <p className="panel status-panel" role="status">Loading HTTP results…</p>}
    {state.data && <HttpResults data={state.data} source={source} query={query} onPage={load} />}
  </>
}
