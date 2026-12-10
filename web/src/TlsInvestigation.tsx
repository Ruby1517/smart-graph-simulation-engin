import { useEffect, useState } from 'react'
import { loadTls, type TlsPage, type TlsView } from './investigationApi'
import { Pagination } from './Pagination'
import { filename } from './format'

const labels: Record<string, string> = {
  deprecated_version: 'Deprecated protocol version',
  certificate_outside_validity: 'Certificate outside validity at session time',
  reported_validation_failure: 'Reported certificate validation failure',
  certificate_reuse: 'Certificate reused across server names',
  unsuccessful_sessions: 'Repeated unsuccessful sessions',
  rare_client_fingerprint: 'Rare logged client fingerprint',
  sensor_capture_uid: 'Scoped connection UID',
  endpoint_time_window: 'Endpoint and UTC window',
  dns_answer_ttl: 'DNS answer and TTL',
  uid_conflict: 'Conflicting scoped UID',
  no_connection_candidate: 'No connection candidate',
}
const refKey = (ref: { source: number; line: number }) => `${ref.source}/${ref.line}`
type Sources = { filename: string }[]

function reference(ref: { source: number; line: number }, sources: Sources) {
  const file = sources[ref.source]
  return `Source ${ref.source + 1}${file ? ` (${filename(file.filename)})` : ''}, line ${ref.line}`
}

function Distribution({ title, entries }: { title: string; entries: { name: string; records: number }[] }) {
  const maximum = Math.max(1, ...entries.map(row => row.records))
  return <section className="panel">
    <div className="panel-heading"><h2>{title}</h2></div>
    {entries.length ? <div className="table-scroll"><table>
      <thead><tr><th>Value</th><th>Records</th><th>Frequency</th></tr></thead>
      <tbody>{entries.map((row, index) => <tr key={index}>
        <td className="http-evidence">{row.name}</td><td>{row.records}</td>
        <td><meter max={maximum} value={row.records} aria-label={`${row.name} frequency`} /></td>
      </tr>)}</tbody>
    </table></div> : <p className="status-panel">No recorded values.</p>}
  </section>
}

export function TlsResults({ page, sources, view }: { page: TlsPage; sources: Sources; view: TlsView }) {
  if (view === 'certificates') return <section className="panel">
    <div className="panel-heading"><h2>Certificate inventory</h2><p>{page.total} records · Validity boundaries in UTC</p></div>
    {page.certificates.length ? <div className="table-scroll"><table className="correlation-table">
      <thead><tr><th>Certificate</th><th>Issuer and identity</th><th>Validity (UTC)</th><th>Key and SANs</th><th>Evidence</th></tr></thead>
      <tbody>{page.certificates.map(cert => <tr key={refKey(cert)}>
        <td className="http-evidence"><span>{cert.subject || 'Subject unavailable'}</span>
          <small className="source-time">{cert.serial && `Serial ${cert.serial}`}</small></td>
        <td className="http-evidence">{cert.issuer || 'Issuer unavailable'}
          {cert.fuid && <small className="source-time">FUID {cert.fuid}</small>}
          {cert.fingerprint && <small className="source-time">Fingerprint {cert.fingerprint}</small>}
          {cert.validation && <small className="source-time">Validation {cert.validation}</small>}</td>
        <td>From {cert.not_before_utc || 'unavailable'}<small className="source-time">To {cert.not_after_utc || 'unavailable'}</small></td>
        <td className="http-evidence">{[cert.key_type, cert.key_algorithm, cert.key_length, cert.signature_algorithm].filter(Boolean).join(' · ')}
          {[...cert.san_dns, ...cert.san_ip, ...cert.san_uri, ...cert.san_email].map((san, index) => <small key={index} className="source-time">{san}</small>)}</td>
        <td>{reference(cert, sources)}<small className="source-time">{cert.time_utc}</small>
          <small className="source-time">Original {cert.timestamp}</small></td>
      </tr>)}</tbody>
    </table></div> : <p className="status-panel">No certificate rows match. Include x509.log for certificate evidence.</p>}
  </section>

  if (view === 'findings') return <section className="panel">
    <div className="panel-heading"><h2>TLS indicators</h2><p>{page.total} investigative findings</p></div>
    {page.findings.length ? <ul className="history-list">{page.findings.map((item, index) => <li key={index}>
      <h3>{labels[item.rule] ?? item.rule}</h3>
      <p className="http-evidence">{item.entity} · {item.value} {item.metric} · Threshold {item.comparison.replaceAll('_', ' ')} {item.threshold}</p>
      <p className="muted">{item.first_utc} to {item.last_utc}</p>
      <p>{item.limitation}</p><p>Possible benign explanation · {item.benign}</p>
      <p>{item.references.map(ref => reference(ref, sources)).join(' · ')}</p>
    </li>)}</ul> : <p className="status-panel">No matching TLS indicators.</p>}
  </section>

  return <section className="panel">
    <div className="panel-heading"><h2>TLS UTC timeline</h2><p>{page.total} sessions</p></div>
    {page.sessions.length ? <div className="table-scroll"><table className="correlation-table">
      <thead><tr><th>UTC / original time</th><th>Endpoints and server name</th><th>Handshake</th><th>Supporting evidence</th></tr></thead>
      <tbody>{page.sessions.map(row => <tr key={refKey(row)}>
        <td className="time mono">{row.time_utc}<small className="source-time">{row.timestamp}</small></td>
        <td className="http-evidence">{row.origin || 'Unknown client'}{row.origin_port === null ? '' : ` (${row.origin_port})`}
          {' → '}{row.responder || 'Unknown server'}{row.responder_port === null ? '' : ` (${row.responder_port})`}
          <small className="source-time">{row.server_name || 'Server name unavailable'}</small></td>
        <td className="http-evidence">{[row.version, row.cipher].filter(Boolean).join(' · ') || 'Protocol details unavailable'}
          <small className="source-time">{row.established === null ? 'Establishment unknown' : row.established ? 'Established' : 'Unsuccessful'}
            {' · '}{row.resumed === null ? 'Resumption unknown' : row.resumed ? 'Resumed' : 'Not resumed'}</small>
          {(row.validation || row.validation_code !== null) && <small className="source-time">Validation {row.validation} {row.validation_code}</small>}
          {row.ja3 && <small className="source-time">JA3 {row.ja3}</small>}
          {row.ja4 && <small className="source-time">JA4 {row.ja4}</small>}</td>
        <td className="http-evidence">{reference(row, sources)}
          {row.uid && <small className="source-time">UID {row.uid}</small>}
          {page.links.filter(link => refKey(link.session) === refKey(row)).map((link, index) => <small key={index} className="source-time">
            <span className={`correlation-confidence ${link.confidence}`}>{link.confidence}</span>
            {' '}{link.role.replaceAll('_', ' ')} · {link.references.map(ref => reference(ref, sources)).join(' · ')}
          </small>)}
          {page.context.filter(link => link.session === refKey(row)).map((link, index) => <small key={index} className="source-time" title={link.limitation}>
            <span className={`correlation-confidence ${link.confidence}`}>{link.confidence}</span>
            {' '}{labels[link.method] ?? link.method} · {link.references.map(ref =>
              `${reference(ref, sources)}${ref.domain ? ` (${ref.domain})` : ''}`).join(' · ')}
          </small>)}
        </td>
      </tr>)}</tbody>
    </table></div> : <p className="status-panel">No TLS sessions match.</p>}
  </section>
}

const profiles = [
  ['versions', 'TLS versions'], ['ciphers', 'Cipher suites'], ['server_names', 'Observed server names'],
  ['session_states', 'Establishment'], ['resumption', 'Resumption'], ['issuers', 'Certificate issuers'],
  ['clients', 'Client activity'], ['servers', 'Server activity'], ['certificate_reuse', 'Certificate reuse'],
  ['client_fingerprints', 'Logged JA3 / JA4 fingerprints'],
]

export function TlsInvestigation({ job, archived, sources, certificatesOnly }: {
  job: string; archived: boolean; sources: Sources; certificatesOnly: boolean
}) {
  const [input, setInput] = useState('')
  const [query, setQuery] = useState<{ view: TlsView; filter: string; offset: number }>({
    view: certificatesOnly ? 'certificates' : 'sessions', filter: '', offset: 0,
  })
  const [state, setState] = useState<{ data?: TlsPage; error?: string }>({})
  useEffect(() => {
    const controller = new AbortController()
    loadTls(job, query.view, query.filter, query.offset, controller.signal, archived).then(
      data => { if (!controller.signal.aborted) setState({ data }) },
      (error: unknown) => {
        if (!controller.signal.aborted) setState({ error: error instanceof Error ? error.message : 'Could not load TLS results.' })
      },
    )
    return () => controller.abort()
  }, [job, archived, query])

  function change(next: typeof query) { setState({}); setQuery(next) }
  const { data, error } = state
  return <>
    <div className="correlation-views" aria-label="TLS views">
      {([['sessions', 'TLS timeline'], ['certificates', 'Certificate explorer'], ['findings', 'TLS findings']] as const).map(([view, label]) =>
        <button key={view} type="button" className={`button ${query.view === view ? 'primary-button' : ''}`}
          aria-pressed={query.view === view} onClick={() => change({ ...query, view, offset: 0 })}>{label}</button>)}
    </div>
    <form className="panel status-panel correlation-views" onSubmit={event => {
      event.preventDefault()
      change({ ...query, filter: input.trim(), offset: 0 })
    }}>
      <label htmlFor="tls-filter">Filter by server name or certificate</label>
      <input type="search" id="tls-filter" maxLength={253} value={input} onChange={event => setInput(event.target.value)} />
      <button className="button primary-button" type="submit">Apply TLS filter</button>
    </form>
    {error && <p className="panel status-panel" role="alert">{error}</p>}
    {!data && !error && <p className="panel status-panel" role="status">Loading TLS results…</p>}
    {data && <>
      <p className="panel status-panel">{data.limitations}</p>
      <TlsResults page={data} sources={sources} view={query.view} />
      <Pagination label={query.view} start={data.offset} count={Math.min(20, data.total - data.offset)} total={data.total}
        onPage={offset => change({ ...query, offset })} />
      <details className="panel"><summary className="status-panel">Capture-wide TLS statistics</summary>
        <div className="overview-grid status-panel tls-profile-grid">{profiles.filter(([name]) => data.statistics[name]).map(([name, title]) =>
          <Distribution key={name} title={title} entries={data.statistics[name]} />)}</div>
      </details>
    </>}
  </>
}
