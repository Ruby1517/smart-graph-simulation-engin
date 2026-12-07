import { useEffect, useState } from 'react'
import { loadDns, type DnsPage } from './investigationApi'

const ruleNames: Record<string, string> = {
  high_query_rate: 'High query rate',
  repeated_failures: 'Repeated failure responses',
  distinct_subdomains: 'Many distinct subdomains',
  dga_like_name: 'DGA-like name',
  low_ttl_answer_rotation: 'Low TTL and changing answers',
  unusual_txt_activity: 'Unusual TXT activity',
}

function Distribution({ title, counts }: { title: string; counts: DnsPage['hosts'] }) {
  return <section className="panel">
    <div className="panel-heading"><h2>{title}</h2><p>Up to 12 of the most frequent values in the filtered results.</p></div>
    {counts.length ? <table>
      <thead><tr><th>Value</th><th>Observations</th></tr></thead>
      <tbody>{counts.map((row, index) => <tr key={index}><td className="mono">{row.name}</td><td>{row.records}</td></tr>)}</tbody>
    </table> : <p className="status-panel">No matching observations.</p>}
  </section>
}

export function DnsResults({ data, source, offset, findingOffset, onPage, onFindingPage }: {
  data: DnsPage; source?: string; offset: number; findingOffset: number
  onPage: (offset: number) => void; onFindingPage: (offset: number) => void
}) {
  return <>
    <div className="overview-grid">
      <Distribution title="Originator activity" counts={data.hosts} />
      <Distribution title="Response-code distribution" counts={data.responses} />
    </div>
    <section className="panel">
      <div className="panel-heading">
        <h2>UTC timeline</h2>
        <p>{data.total} observations. Line numbers refer to the captured evidence{source ? ` (${source})` : ''}.</p>
      </div>
      {data.observations.length > 0 && <div className="table-scroll"><table>
        <thead><tr><th>UTC / original time</th><th>Originator → resolver</th><th>Query / type</th><th>Response</th><th>Answers / TTLs (s)</th><th>Line</th></tr></thead>
        <tbody>{data.observations.map(row => <tr key={row.line}>
          <td className="mono time">{row.time_utc}<small className="source-time">{row.timestamp}</small></td>
          <td className="mono">{row.source_ip} → {row.resolver_ip}</td>
          <td>{row.query || 'Unavailable'}<small className="source-time">{row.query_type || 'Unknown type'}</small></td>
          <td>{row.response_code}</td>
          <td>{row.answers.join(', ') || '—'}<small className="source-time">{row.ttls_seconds.join(', ')}</small></td>
          <td>{row.line}</td>
        </tr>)}</tbody>
      </table></div>}
      <Pagination label="observations" start={offset} count={data.observations.length} total={data.total} onPage={onPage} />
    </section>
    <section className="panel">
      <div className="panel-heading">
        <h2>DNS indicators</h2>
        <p>{data.finding_total} findings. Aggregate rules use an inclusive {data.settings.window_seconds}-second window.
          DGA-like labels require {data.settings.label_digits} digits. Answer rotation uses TTLs up to {data.settings.low_ttl_seconds} seconds.</p>
        <p>Investigate each indicator in context. Domain filters show domain-scoped findings. Clear the filter for host-wide findings.</p>
      </div>
      {data.findings.length > 0 && <ul className="history-list">{data.findings.map(finding => <li key={JSON.stringify([finding.rule, finding.source_ip, finding.resolver_ip, finding.domain])}>
        <h3>{ruleNames[finding.rule] ?? finding.rule}</h3>
        <p className="mono">{[finding.source_ip, finding.resolver_ip, finding.domain].filter(Boolean).join(' · ')}</p>
        <p>{finding.value} {finding.metric} · Threshold {finding.threshold}</p>
        <p className="muted">{finding.first_seen_utc} to {finding.last_seen_utc} · Sample lines {finding.lines.join(', ')}</p>
        <p>{finding.benign_explanation}</p>
      </li>)}</ul>}
      <Pagination label="findings" start={findingOffset} count={data.findings.length} total={data.finding_total} onPage={onFindingPage} />
    </section>
  </>
}

function Pagination({ label, start, count, total, onPage }: {
  label: string; start: number; count: number; total: number; onPage: (offset: number) => void
}) {
  if (total <= 20) return null
  return <div className="report-footer">
    <button className="button" disabled={start === 0} onClick={() => onPage(Math.max(0, start - 20))}>Previous {label}</button>
    <span>{start + 1}–{start + count} of {total}</span>
    <button className="button" disabled={start + count >= total} onClick={() => onPage(start + count)}>Next {label}</button>
  </div>
}

export function DnsInvestigation({ job, archived, source }: { job: string; archived: boolean; source?: string }) {
  const [input, setInput] = useState('')
  const [query, setQuery] = useState({ q: '', offset: 0, findingOffset: 0 })
  const [state, setState] = useState<{ data?: DnsPage; error?: string }>({})

  useEffect(() => {
    const controller = new AbortController()
    loadDns(job, query.q, query.offset, query.findingOffset, controller.signal, archived).then(
      data => { if (!controller.signal.aborted) setState({ data }) },
      (error: unknown) => {
        if (!controller.signal.aborted) setState({ error: error instanceof Error ? error.message : 'Could not open DNS results.' })
      },
    )
    return () => controller.abort()
  }, [job, archived, query])

  function load(next: typeof query) {
    setState({})
    setQuery(next)
  }

  return <>
    <form className="panel history-toolbar" onSubmit={event => {
      event.preventDefault()
      load({ q: input.trim(), offset: 0, findingOffset: 0 })
    }}>
      <label htmlFor="dns-domain">Filter by domain</label>
      <input id="dns-domain" type="search" maxLength={253} value={input} onChange={event => setInput(event.target.value)} />
      <button className="button" type="submit">Filter</button>
    </form>
    {state.error && <p className="panel status-panel" role="alert">{state.error}</p>}
    {!state.data && !state.error && <p className="panel status-panel" role="status">Loading DNS results…</p>}
    {state.data && <DnsResults data={state.data} source={source} offset={query.offset} findingOffset={query.findingOffset}
      onPage={offset => load({ ...query, offset })} onFindingPage={findingOffset => load({ ...query, findingOffset })} />}
  </>
}
