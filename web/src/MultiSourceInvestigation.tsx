import { useEffect, useRef, useState, type FormEvent } from 'react'
import { startCorrelation, waitForInvestigation, type EvidenceFile } from './investigationApi'
import { MAX_CORRELATION_FILES } from '../investigation-limits.mjs'

type Source = Omit<EvidenceFile, 'file'> & { id: number; file?: File }

export function MultiSourceInvestigation({ onOpen }: { onOpen: (id: string) => void }) {
  const nextId = useRef(2)
  const [sources, setSources] = useState<Source[]>([
    { id: 0, format: 'conn', sensor: '', capture: '' },
    { id: 1, format: 'dns', sensor: '', capture: '' },
  ])
  const [window, setWindow] = useState('60')
  const [threshold, setThreshold] = useState('5')
  const [status, setStatus] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [ready, setReady] = useState('')
  const active = useRef<AbortController | null>(null)
  useEffect(() => () => active.current?.abort(), [])

  function change(id: number, update: Partial<Source>) {
    setSources(current => current.map(source => source.id === id ? { ...source, ...update } : source))
    setReady('')
  }

  async function run(event: FormEvent) {
    event.preventDefault()
    if (busy) return
    const files = sources.flatMap(({ id: _id, file, ...source }) => file ? [{ ...source, file }] : [])
    if (files.length !== sources.length) return
    const controller = new AbortController()
    active.current = controller
    setBusy(true)
    setStatus('Transferring evidence locally…')
    setError('')
    setReady('')
    try {
      const job = await startCorrelation(files, window, threshold, controller.signal)
      setStatus('Correlating evidence…')
      await waitForInvestigation(job.id, controller.signal)
      if (!controller.signal.aborted) {
        setStatus('Multi-source analysis complete.')
        setReady(job.id)
      }
    } catch (error) {
      if (!controller.signal.aborted) {
        setStatus('')
        setError(error instanceof Error ? error.message : 'Could not correlate the evidence.')
      }
    } finally {
      if (!controller.signal.aborted) setBusy(false)
    }
  }

  return <section className="panel">
    <div className="panel-heading"><h2>Multi-source investigation</h2>
      <p>Add two to nine Zeek ASCII logs. Use matching sensor and capture IDs only for logs from the same capture.</p></div>
    <form className="investigation-form" onSubmit={run}>
      <fieldset disabled={busy}>
        {sources.map((source, index) => <fieldset className="source-fields" key={source.id}>
          <legend>Evidence source {index + 1}</legend>
          <label htmlFor={`source-file-${source.id}`}>File</label>
          <input id={`source-file-${source.id}`} type="file" required accept=".log,.tsv,.txt"
            onChange={event => change(source.id, { file: event.target.files?.[0] })} />
          <label htmlFor={`source-format-${source.id}`}>Zeek log type</label>
          <select id={`source-format-${source.id}`} value={source.format}
            onChange={event => change(source.id, { format: event.target.value as Source['format'] })}>
            <option value="conn">Connection</option><option value="dns">DNS</option><option value="http">HTTP</option><option value="ssl">TLS (ssl.log)</option><option value="x509">Certificates (x509.log)</option>
          </select>
          <div className="investigation-numbers">
            <div><label htmlFor={`sensor-${source.id}`}>Sensor ID</label>
              <input id={`sensor-${source.id}`} required maxLength={64} pattern="[A-Za-z0-9_.\x2D]+"
                value={source.sensor} onChange={event => change(source.id, { sensor: event.target.value })} /></div>
            <div><label htmlFor={`capture-${source.id}`}>Capture ID</label>
              <input id={`capture-${source.id}`} required maxLength={64} pattern="[A-Za-z0-9_.\x2D]+"
                value={source.capture} onChange={event => change(source.id, { capture: event.target.value })} /></div>
          </div>
          {sources.length > 2 && <button type="button" className="button"
            onClick={() => { setSources(current => current.filter(item => item.id !== source.id)); setReady('') }}>Remove source {index + 1}</button>}
        </fieldset>)}
        <button type="button" className="button" disabled={sources.length === MAX_CORRELATION_FILES} onClick={() => {
          const id = nextId.current++
          const { sensor, capture } = sources[sources.length - 1]
          setSources([...sources, { id, format: 'http', sensor, capture }])
          setReady('')
        }}>Add evidence source</button>
        <div className="investigation-numbers">
          <div><label htmlFor="correlation-window">UTC window (seconds)</label>
            <input id="correlation-window" required type="number" min="1" max="2147483647" value={window}
              onChange={event => { setWindow(event.target.value); setReady('') }} /></div>
          <div><label htmlFor="correlation-threshold">Connection port threshold</label>
            <input id="correlation-threshold" required type="number" min="1" max="65536" value={threshold}
              onChange={event => { setThreshold(event.target.value); setReady('') }} /></div>
        </div>
        <button type="submit" className="button primary-button">Start correlation</button>
      </fieldset>
    </form>
    {status && <p className="status-panel" role="status">{status}</p>}
    {error && <p className="status-panel" role="alert">{error}</p>}
    {ready && <div className="status-panel"><button type="button" className="button" onClick={() => onOpen(ready)}>
      View correlation results
    </button></div>}
  </section>
}
