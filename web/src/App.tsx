import { lazy, Suspense, useEffect, useState } from 'react'
import { Activity, CircleAlert, Globe, FilePlus2, FileText, History as HistoryIcon, LayoutGrid, MapPin, Network, RefreshCw, Save, ShieldAlert } from 'lucide-react'
import { loadReport, type Report } from './data'
import { AlertTable, Overview } from './Overview'
import { Reports } from './Reports'
import { Investigation, InvestigationMap, PagedAlerts } from './Investigation'
import { History } from './History'
import { DnsInvestigation } from './DnsInvestigation'
import { HttpInvestigation } from './HttpInvestigation'
import { TlsInvestigation } from './TlsInvestigation'
import { MultiSourceInvestigation } from './MultiSourceInvestigation'
import { CorrelationInvestigation } from './CorrelationInvestigation'
import { loadInvestigation, reportDownload, saveHistory, type InvestigationCounts } from './investigationApi'

const NetworkGraph = lazy(() => import('./NetworkGraph'))
const GisMap = lazy(() => import('./GisMap'))

const pages = {
  overview: { label: 'Overview', title: 'Investigation Overview', description: 'Traffic, protocol activity, and security findings from the local report.', icon: LayoutGrid },
  network: { label: 'Network Graph', title: 'Network Graph', description: 'Explore the IP addresses and directed relationships available in the report.', icon: Network },
  map: { label: 'GIS Map', title: 'GIS Map', description: 'View locations and communication lines exported by the analysis engine.', icon: MapPin },
  alerts: { label: 'Security Alerts', title: 'Security Alerts', description: 'Review possible port-scan activity and its observation window.', icon: ShieldAlert },
  dns: { label: 'DNS Investigation', title: 'DNS Investigation', description: 'Review query activity, response codes, and investigative indicators.', icon: Globe },
  http: { label: 'HTTP Investigation', title: 'HTTP Investigation', description: 'Review requests, response codes, and behavioral indicators.', icon: Activity },
  tls: { label: 'TLS Investigation', title: 'TLS Investigation', description: 'Review sessions, certificates, and supporting evidence.', icon: ShieldAlert },
  timeline: { label: 'Investigation Timeline', title: 'Investigation Timeline', description: 'Trace events and supporting evidence across sources.', icon: Activity },
  reports: { label: 'Investigation Reports', title: 'Investigation Reports', description: 'Review the analysis summary and verify evidence provenance.', icon: FileText },
  run: { label: 'New Investigation', title: 'New Investigation', description: 'Analyze local evidence with the C++ engine.', icon: FilePlus2 },
  history: { label: 'History', title: 'Investigation History', description: 'Find, reopen, and delete results saved on this device.', icon: HistoryIcon },
} as const
type Page = keyof typeof pages

function pageFromHash(): Page {
  const hash = window.location.hash.slice(1)
  return Object.prototype.hasOwnProperty.call(pages, hash) ? hash as Page : 'overview'
}

type Dataset = { report: Report; counts?: InvestigationCounts }
type ResultSource = { id: string; archived: boolean }
type LoadState = { status: 'loading' } | ({ status: 'ready' } & Dataset) | { status: 'error'; message: string }

function Loading() {
  return <div className="panel status-panel" role="status"><RefreshCw className="spin" size={20} /> Loading local investigation data…</div>
}

function PageContent({ page, report, counts, job }: Dataset & { page: Page; job?: ResultSource }) {
  switch (page) {
    case 'overview': return <Overview report={report} counts={counts} />
    case 'network': return <NetworkGraph report={report} limited={!!job} />
    case 'map': return job ? <InvestigationMap job={job.id} archived={job.archived} /> : <GisMap report={report} />
    case 'reports': return <Reports report={report} download={job ? reportDownload(job.id, job.archived) : undefined} />
    case 'dns': return report.dns && job
      ? <DnsInvestigation job={job.id} archived={job.archived} source={report.evidence.sources[0]?.filename} />
      : <div className="panel status-panel">Open a saved DNS report or select Zeek dns.log in New Investigation.</div>
    case 'http': return report.http && job
      ? <HttpInvestigation job={job.id} archived={job.archived} source={report.evidence.sources[0]?.filename} />
      : <div className="panel status-panel">Open a saved HTTP report or select Zeek http.log in New Investigation.</div>
    case 'tls': return (report.tls || report.certificates) && job
      ? <TlsInvestigation job={job.id} archived={job.archived} sources={report.evidence.sources} certificatesOnly={!report.tls} />
      : <div className="panel status-panel">Open an SSL/TLS or X.509 investigation to view results.</div>
    case 'timeline': return report.correlation && job
      ? <CorrelationInvestigation job={job.id} archived={job.archived} />
      : <div className="panel status-panel">Open a multi-source result from New Investigation or History.</div>
    case 'alerts': return <>
      <div className="notice amber-notice"><strong>Investigate the context</strong>
        <p>Port-scan alerts identify patterns that warrant investigation. {report.timestamp_policy
          ? 'UTC observation times are shown with their original source values.'
          : 'This report provides original observation strings only.'}</p></div>
      <section className="panel">
        <div className="panel-heading"><h2>Port-scan findings</h2><p>{counts?.alerts ?? report.port_scan_alerts.length} reported alerts{report.analysis_settings ? ` · Threshold ${report.analysis_settings.port_threshold} ports in ${report.analysis_settings.window_seconds} s` : ''}</p></div>
        {job ? <PagedAlerts job={job.id} archived={job.archived} /> : <AlertTable alerts={report.port_scan_alerts} />}
      </section>
    </>
  }
}

export default function App() {
  const [page, setPage] = useState(pageFromHash)
  const [revision, setRevision] = useState(0)
  const [job, setJob] = useState<ResultSource>()
  const [state, setState] = useState<LoadState>({ status: 'loading' })
  const [saving, setSaving] = useState(false)
  const [multiSource, setMultiSource] = useState(false)
  const [saveError, setSaveError] = useState('')
  const current = pages[page]

  useEffect(() => {
    const navigate = () => { setPage(pageFromHash()); window.scrollTo(0, 0) }
    window.addEventListener('hashchange', navigate)
    return () => window.removeEventListener('hashchange', navigate)
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    const data: Promise<Dataset> = job
      ? loadInvestigation(job.id, controller.signal, job.archived)
      : loadReport(controller.signal).then(report => ({ report }))
    data.then(
      dataset => { if (!controller.signal.aborted) setState({ status: 'ready', ...dataset }) },
      (error: unknown) => {
        if (!controller.signal.aborted) setState({
          status: 'error', message: error instanceof Error ? error.message : 'Could not read the local report.',
        })
      },
    )
    return () => controller.abort()
  }, [job, revision])

  function refresh() {
    setState({ status: 'loading' })
    setRevision(value => value + 1)
  }

  function openInvestigation(source?: ResultSource, page: Page = source?.archived ? 'reports' : 'overview') {
    setSaveError('')
    setJob(source)
    refresh()
    window.location.hash = page
  }

  async function saveActive() {
    if (!job || job.archived || saving) return
    const id = job.id
    setSaving(true)
    setSaveError('')
    try {
      await saveHistory(id, new AbortController().signal)
      setJob(current => current?.id === id ? { id, archived: true } : current)
    } catch (error) {
      setSaveError(error instanceof Error ? error.message : 'Could not save the investigation.')
    } finally {
      setSaving(false)
    }
  }

  function onDeleted(id: string) {
    if (job?.id === id && job.archived) {
      setJob(undefined)
      refresh()
    }
  }

  return <div className="app-shell">
    <a className="skip-link" href="#main-content" onClick={event => {
      event.preventDefault(); document.getElementById('main-content')?.focus()
    }}>Skip to content</a>
    <aside className="sidebar">
      <a className="brand" href="#overview">
        <span className="brand-logo"><Activity size={24} strokeWidth={2.4} /></span>
        <span><strong>Smart Graph</strong><small>Network Forensics</small></span>
      </a>
      <div className="nav-area"><p className="nav-caption">Investigation</p>
        <nav aria-label="Investigation pages">
          {Object.entries(pages).map(([id, { label, icon: Icon }]) => <a
            key={id} href={`#${id}`} className={id === page ? 'nav-active' : ''}
            aria-current={id === page ? 'page' : undefined}><Icon size={18} aria-hidden /><span>{label}</span></a>)}
        </nav>
      </div>
      <a className="sidebar-source" href="#reports"><span className="source-icon"><FileText size={17} /></span><span><strong>Evidence provenance</strong><small>Local report and snapshots</small></span></a>
    </aside>
    <div className="workspace">
      <header className="topbar">
        <div className="breadcrumbs"><span>Investigation</span><span aria-hidden>/</span><strong>{current.label}</strong></div>
        <div className="topbar-actions"><span className="local-pill"><i /> {job?.archived ? 'Saved investigation' : job ? 'Local investigation' : 'Demo data'}</span>
          {job && !job.archived && state.status === 'ready' && page !== 'run' && page !== 'history' &&
            <button className="button" onClick={() => void saveActive()} disabled={saving}><Save size={15} /> {saving ? 'Saving…' : 'Save to history'}</button>}
          {job && <button className="button" onClick={() => openInvestigation()}>Open demo</button>}
          <button className="button" onClick={refresh} disabled={state.status === 'loading'}><RefreshCw size={15} /> <span>Refresh data</span></button>
        </div>
      </header>
      <main id="main-content" tabIndex={-1} className="main-content">
        <div className="page-heading"><h1>{current.title}</h1><p>{current.description}</p></div>
        <div hidden={page !== 'run'}>
          <div className="correlation-views investigation-mode" aria-label="Investigation mode">
            <button type="button" className={`button ${!multiSource ? 'primary-button' : ''}`}
              aria-pressed={!multiSource} onClick={() => setMultiSource(false)}>Single source</button>
            <button type="button" className={`button ${multiSource ? 'primary-button' : ''}`}
              aria-pressed={multiSource} onClick={() => setMultiSource(true)}>Multi-source</button>
          </div>
          <div hidden={multiSource}><Investigation onOpen={(id, format) => openInvestigation({ id, archived: false }, format === 'zeek-dns' ? 'dns' : format === 'zeek-http' ? 'http' : (format === 'zeek-ssl' || format === 'zeek-x509') ? 'tls' : 'overview')} /></div>
          <div hidden={!multiSource}><MultiSourceInvestigation onOpen={id => openInvestigation({ id, archived: false }, 'timeline')} /></div>
        </div>
        {page === 'history' && <History onOpen={id => openInvestigation({ id, archived: true })} onDeleted={onDeleted} />}
        {page !== 'run' && page !== 'history' && <div className="page-stack">
          {saveError && <p className="panel status-panel" role="alert">{saveError}</p>}
          {state.status === 'loading' && <Loading />}
          {state.status === 'error' && <section className="panel status-panel" role="alert">
            <CircleAlert size={24} /><div><h2>Could not open the investigation report</h2><p>{state.message}</p>
              {!job && <p>Check the files in <code>web/public/data</code>, then refresh.</p>}</div>
            <button className="button" onClick={refresh}>Try again</button>
          </section>}
          {state.status === 'ready' && <Suspense fallback={<Loading />}><PageContent key={`${job?.id ?? 'demo'}:${job?.archived}:${page}`} page={page} job={job} {...state} /></Suspense>}
        </div>}
      </main>
    </div>
  </div>
}
