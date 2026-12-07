import { useEffect, useState } from 'react'
import { FolderOpen, Trash2 } from 'lucide-react'
import { bytes, filename, number, timestamp } from './format'
import { deleteHistory, listHistory, type HistoryResponse } from './investigationApi'
import { Empty } from './Overview'

export function History({ onOpen, onDeleted }: {
  onOpen: (id: string) => void
  onDeleted: (id: string) => void
}) {
  const [search, setSearch] = useState('')
  const [revision, setRevision] = useState(0)
  const [data, setData] = useState<HistoryResponse>()
  const [listError, setListError] = useState('')
  const [actionError, setActionError] = useState('')
  const [announcement, setAnnouncement] = useState('')
  const [confirm, setConfirm] = useState<string>()
  const [deleting, setDeleting] = useState(false)

  useEffect(() => {
    const controller = new AbortController()
    const timer = setTimeout(() => {
      listHistory(search, controller.signal).then(
        result => { if (!controller.signal.aborted) setData(result) },
        error => { if (!controller.signal.aborted) setListError(error.message) },
      )
    }, search ? 180 : 0)
    return () => { clearTimeout(timer); controller.abort() }
  }, [revision, search])

  function refresh() {
    setData(undefined)
    setListError('')
    setRevision(value => value + 1)
  }

  async function remove(id: string) {
    setDeleting(true)
    setActionError('')
    setAnnouncement('')
    try {
      await deleteHistory(id, new AbortController().signal)
      onDeleted(id)
      setConfirm(undefined)
      setAnnouncement('Saved investigation deleted.')
      refresh()
    } catch (error) {
      setActionError(error instanceof Error ? error.message : 'Could not delete this investigation.')
    } finally {
      setDeleting(false)
    }
  }

  return <section className="panel">
    <div className="panel-heading with-action">
      <div><h2>Saved investigations</h2><p>Open an archived report without running the engine.</p></div>
      <button className="button" onClick={refresh} disabled={deleting}>Refresh history</button>
    </div>
    <div className="history-toolbar">
      <label htmlFor="history-search">Search history</label>
      <input id="history-search" type="search" maxLength={128} placeholder="Filename, IP, or date (YYYY-MM-DD)"
        value={search} onChange={event => {
          setSearch(event.target.value)
          setData(undefined)
          setListError('')
          setConfirm(undefined)
          setActionError('')
          setAnnouncement('')
        }} disabled={deleting} />
      {data && <p className="muted">{number(data.usage.entries)} of {number(data.usage.maxEntries)} saved · {bytes(data.usage.bytes)} of {bytes(data.usage.maxBytes)} used</p>}
    </div>
    {listError && <p className="status-panel" role="alert">{listError}</p>}
    {actionError && <p className="status-panel" role="alert">{actionError}</p>}
    {announcement && <p className="status-panel" role="status">{announcement}</p>}
    {!data && !listError && <p className="status-panel" role="status">Loading investigation history…</p>}
    {data?.entries.length === 0 && <Empty title={search.trim() ? 'No matching investigations' : 'No saved investigations'}
      detail={search.trim() ? 'Try a different filename, IP address, or date.' : 'Complete an analysis and select Save to history.'} />}
    {data && data.entries.length > 0 && <ul className="history-list">
      {data.entries.map(entry => <li key={entry.id}>
        <div className="history-entry">
          <div>
            <h3>{entry.corrupt ? 'Unreadable archive metadata' : entry.sources.map(source => filename(source.filename)).join(', ')}</h3>
            <p className="mono muted">{entry.id}</p>
            {!entry.corrupt && <p className="muted">Created {timestamp(entry.createdAt)} · Saved {timestamp(entry.savedAt)}</p>}
            {!entry.corrupt && <p className="muted">
              {number(entry.records)} {entry.records === 1 ? 'record' : 'records'} · {number(entry.alerts)} {entry.alerts === 1 ? 'alert' : 'alerts'}
            </p>}
          </div>
          <div className="history-actions">
            {!entry.corrupt && <button className="button" onClick={() => onOpen(entry.id)} disabled={deleting}><FolderOpen size={16} /> Open report</button>}
            <button className="button" onClick={() => { setConfirm(entry.id); setActionError(''); setAnnouncement('') }} disabled={deleting}><Trash2 size={16} /> Delete</button>
          </div>
        </div>
        {confirm === entry.id && <div className="notice amber-notice history-confirm">
          <div><strong>Delete this saved investigation?</strong><p>This removes the report from local history. Original evidence is unaffected.</p></div>
          <div className="history-actions">
            <button className="button" onClick={() => setConfirm(undefined)} disabled={deleting}>Cancel</button>
            <button className="button danger-button" onClick={() => void remove(entry.id)} disabled={deleting}>
              {deleting ? 'Deleting…' : 'Delete permanently'}
            </button>
          </div>
        </div>}
      </li>)}
    </ul>}
  </section>
}
