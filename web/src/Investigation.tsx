import { useEffect, useRef, useState, type FormEvent } from 'react'
import { FileSearch, RefreshCw } from 'lucide-react'
import { ALERT_PAGE_SIZE } from '../investigation-limits.mjs'
import { bytes, number } from './format'
import {
  loadInvestigationAlerts, loadInvestigationGeoJSON, startInvestigation, waitForInvestigation,
  type InvestigationSettings,
} from './investigationApi'
import { AlertTable, Empty } from './Overview'

type Progress = { type: 'idle' | 'uploading' | 'running' } |
  { type: 'complete'; id: string; format: InvestigationSettings['format'] } | { type: 'error'; message: string }

function formatFromFilename(filename: string): InvestigationSettings['format'] | undefined {
  if (/\.csv$/i.test(filename)) return 'csv'
  if (/(^|[_.-])dns\.log$/i.test(filename)) return 'zeek-dns'
  if (/(^|[_.-])ssl\.log$/i.test(filename)) return 'zeek-ssl'
  if (/(^|[_.-])x509\.log$/i.test(filename)) return 'zeek-x509'
  if (/(^|[_.-])http\.log$/i.test(filename)) return 'zeek-http'
  if (/\.(log|tsv)$/i.test(filename)) return 'zeek'
}

export function Investigation({ onOpen }: { onOpen: (id: string, format: InvestigationSettings['format']) => void }) {
  const [file, setFile] = useState<File>()
  const [settings, setSettings] = useState<InvestigationSettings>({ format: 'csv', threshold: '5', window: '60' })
  const [progress, setProgress] = useState<Progress>({ type: 'idle' })
  const current = useRef<AbortController>(null)
  const busy = progress.type === 'uploading' || progress.type === 'running'
  useEffect(() => () => current.current?.abort(), [])

  async function start(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!file || busy) return
    const controller = new AbortController()
    current.current = controller
    setProgress({ type: 'uploading' })
    try {
      const job = await startInvestigation(file, settings, controller.signal)
      setProgress({ type: 'running' })
      await waitForInvestigation(job.id, controller.signal)
      if (!controller.signal.aborted) setProgress({ type: 'complete', id: job.id, format: settings.format })
    } catch (error) {
      if (!controller.signal.aborted) setProgress({
        type: 'error', message: error instanceof Error ? error.message : 'The local investigation failed.',
      })
    }
  }

  return <div className="investigation-layout">
    <section className="panel">
      <div className="panel-heading"><h2>Evidence and settings</h2><p>Choose a file from this device and set the scan criteria.</p></div>
      <form className="investigation-form" onSubmit={start}>
        <fieldset disabled={busy}>
          <label htmlFor="evidence-file">Evidence file</label>
          <input id="evidence-file" type="file" required accept=".csv,.log,.tsv,.txt" onChange={event => {
            const chosen = event.target.files?.[0]
            setFile(chosen)
            const format = chosen && formatFromFilename(chosen.name)
            if (format) setSettings(old => ({ ...old, format }))
            setProgress({ type: 'idle' })
          }} />
          <p className="muted">{file ? `${bytes(file.size)} selected` : 'CSV or tab-separated Zeek conn.log, dns.log, or http.log · Maximum 32 MiB'}</p>
          <label htmlFor="evidence-format">Input format</label>
          <select id="evidence-format" value={settings.format} onChange={event => setSettings({
            ...settings, format: event.target.value as InvestigationSettings['format'],
          })}><option value="csv">CSV</option><option value="zeek">Zeek conn.log (ASCII)</option><option value="zeek-dns">Zeek dns.log (ASCII)</option><option value="zeek-http">Zeek http.log (ASCII)</option><option value="zeek-ssl">Zeek ssl.log (ASCII)</option><option value="zeek-x509">Zeek x509.log (ASCII)</option></select>
          <div className="investigation-numbers">
            {(settings.format === 'csv' || settings.format === 'zeek') && <div><label htmlFor="port-threshold">Distinct port threshold</label>
              <input id="port-threshold" type="number" min={1} max={65536} step={1} required value={settings.threshold}
                onChange={event => setSettings({ ...settings, threshold: event.target.value })} /></div>}
            <div><label htmlFor="window">Observation window (seconds)</label>
              <input id="window" type="number" min={1} max={2147483647} step={1} required value={settings.window}
                onChange={event => setSettings({ ...settings, window: event.target.value })} /></div>
          </div>
          <button className="button primary-button" disabled={busy || !file} type="submit"><FileSearch size={16} /> Start analysis</button>
        </fieldset>
      </form>
    </section>
    <section className="panel run-status">
      <div className="panel-heading"><h2>Investigation status</h2></div>
      <div className="run-status-body">
        {progress.type === 'idle' && <p className="muted">Ready when you select a file.</p>}
        {progress.type === 'uploading' && <p role="status"><RefreshCw size={17} className="spin" /> Transferring evidence locally…</p>}
        {progress.type === 'running' && <p role="status"><RefreshCw size={17} className="spin" /> C++ engine is analyzing the evidence…</p>}
        {progress.type === 'error' && <div role="alert"><strong>Analysis failed</strong><p>{progress.message}</p></div>}
        {progress.type === 'complete' && <><p role="status">Analysis complete</p>
          <button className="button primary-button" onClick={() => onOpen(progress.id, progress.format)}>View results</button></>}
        <p className="muted">The engine reads a snapshot and uses UTC for observation times. Source files stay on this device.</p>
      </div>
    </section>
  </div>
}

export function PagedAlerts({ job, archived = false }: { job: string; archived?: boolean }) {
  const [offset, setOffset] = useState(0)
  const [page, setPage] = useState<Awaited<ReturnType<typeof loadInvestigationAlerts>> | null>(null)
  const [error, setError] = useState('')
  useEffect(() => {
    const controller = new AbortController()
    loadInvestigationAlerts(job, offset, controller.signal, archived).then(
      data => { if (!controller.signal.aborted) setPage(data) },
      problem => { if (!controller.signal.aborted) setError(problem.message) },
    )
    return () => controller.abort()
  }, [job, offset, archived])
  function navigate(next: number) {
    setPage(null)
    setError('')
    setOffset(next)
  }
  if (error) return <p className="status-panel" role="alert">{error}</p>
  if (!page) return <p className="status-panel" role="status">Loading alert page…</p>
  const end = page.offset + page.items.length
  return <>
    <AlertTable alerts={page.items} />
    {page.total > ALERT_PAGE_SIZE && <div className="pagination">
      <span>{number(page.offset + 1)}–{number(end)} of {number(page.total)} alerts</span>
      <div><button className="button" disabled={!page.offset} onClick={() => navigate(Math.max(0, page.offset - ALERT_PAGE_SIZE))}>Previous</button>
        <button className="button" disabled={end >= page.total} onClick={() => navigate(end)}>Next</button></div>
    </div>}
  </>
}

export function InvestigationMap({ job, archived = false }: { job: string; archived?: boolean }) {
  const [state, setState] = useState<{ ready: true } | { error: string } | null>(null)
  useEffect(() => {
    const controller = new AbortController()
    loadInvestigationGeoJSON(job, controller.signal, archived).then(
      () => { if (!controller.signal.aborted) setState({ ready: true }) },
      error => { if (!controller.signal.aborted) setState({ error: error.message }) },
    )
    return () => controller.abort()
  }, [job, archived])
  return <section className="panel">
    {!state ? <p className="status-panel" role="status">Loading investigation GeoJSON…</p>
      : 'error' in state ? <p className="status-panel" role="alert">{state.error}</p>
      : <Empty title="Locations unknown" detail="The engine returned no geographic features for this evidence." />}
  </section>
}
