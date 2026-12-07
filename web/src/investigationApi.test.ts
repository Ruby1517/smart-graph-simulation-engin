import { afterEach, expect, it, vi } from 'vitest'
import sample from './fixtures/investigation_report.json'
import {
  loadInvestigation, loadInvestigationAlerts, loadInvestigationGeoJSON,
  startInvestigation, waitForInvestigation, listHistory, saveHistory, deleteHistory, reportDownload,
} from './investigationApi'

const id = '509dd318-1e4c-4bed-b673-d0d44f592170'
const signal = new AbortController().signal
const settings = { format: 'csv' as const, threshold: '5', window: '60' }
afterEach(() => vi.unstubAllGlobals())

it('submits file bytes, polls completion, and requests bounded result views', async () => {
  const empty = { type: 'FeatureCollection', features: [] }
  const fetchMock = vi.fn()
    .mockResolvedValueOnce(Response.json({ id, status: 'running' }, { status: 202 }))
    .mockResolvedValueOnce(Response.json({ id, status: 'running' }))
    .mockResolvedValueOnce(Response.json({ id, status: 'complete' }))
    .mockResolvedValueOnce(Response.json({
      report: sample, counts: { alerts: 31, sourceIps: 40, protocols: 1, destinationPorts: 6 },
    }))
    .mockResolvedValueOnce(Response.json({ items: sample.port_scan_alerts, offset: 25, total: 31 }))
    .mockResolvedValueOnce(Response.json({ status: 'unknown', points: empty, lines: empty }))
  vi.stubGlobal('fetch', fetchMock)
  const file = new File(['csv contents'], 'example traffic.csv')
  const job = await startInvestigation(file, settings, signal)
  await expect(waitForInvestigation(job.id, signal, 0)).resolves.toMatchObject({ status: 'complete' })
  await expect(loadInvestigation(id, signal)).resolves.toMatchObject({ counts: { alerts: 31 } })
  await expect(loadInvestigationAlerts(id, 25, signal)).resolves.toMatchObject({ offset: 25, total: 31 })
  await expect(loadInvestigationGeoJSON(id, signal)).resolves.toMatchObject({ status: 'unknown' })
  expect(fetchMock.mock.calls[0][0]).toContain('filename=example+traffic.csv')
  expect(fetchMock.mock.calls[0][1]).toMatchObject({
    method: 'POST', body: file, headers: { 'Content-Type': 'application/octet-stream' },
  })
  expect(fetchMock.mock.calls.map(([url]) => url).slice(3)).toEqual([
    `/api/investigations/${id}/summary`, `/api/investigations/${id}/alerts?offset=25`,
    `/api/investigations/${id}/geojson`,
  ])
})

it('surfaces engine and transport failures', async () => {
  vi.stubGlobal('fetch', vi.fn()
    .mockResolvedValueOnce(Response.json({ id, status: 'failed', error: 'Invalid CSV header' }))
    .mockRejectedValueOnce(new Error('offline')))
  await expect(waitForInvestigation(id, signal)).rejects.toThrow('Invalid CSV header')
  await expect(loadInvestigation(id, signal)).rejects.toThrow('Could not reach')
})

it('saves, searches, opens and deletes archived entries through history routes', async () => {
  const list = {
    entries: [{
      id, corrupt: false, createdAt: '2026-11-04T10:32:00Z', savedAt: '2026-11-04T10:33:00Z',
      generatedAt: '2026-11-04T10:32:01Z', records: 15, alerts: 1, sizeBytes: 4096,
      sources: [{ filename: 'input/traffic.csv', sha256: sample.evidence.sources[0].sha256 }],
    }],
    usage: { entries: 1, bytes: 4096, maxEntries: 30, maxBytes: 134217728 },
  }
  const fetchMock = vi.fn()
    .mockResolvedValueOnce(Response.json({ id, saved: true }, { status: 201 }))
    .mockResolvedValueOnce(Response.json(list))
    .mockResolvedValueOnce(Response.json({
      report: sample, counts: { alerts: 1, sourceIps: 4, protocols: 1, destinationPorts: 6 },
    }))
    .mockResolvedValueOnce(Response.json({ id, deleted: true }))
  vi.stubGlobal('fetch', fetchMock)
  await expect(saveHistory(id, signal)).resolves.toMatchObject({ saved: true })
  await expect(listHistory('192.168.1.50', signal)).resolves.toEqual(list)
  await expect(loadInvestigation(id, signal, true)).resolves.toMatchObject({ report: sample })
  expect(reportDownload(id, true)).toBe(`/api/history/${id}/report`)
  await expect(deleteHistory(id, signal)).resolves.toMatchObject({ deleted: true })
  expect(fetchMock.mock.calls.map(([path]) => path)).toEqual([
    `/api/history/${id}`, '/api/history?q=192.168.1.50', `/api/history/${id}/summary`, `/api/history/${id}`,
  ])
  expect(fetchMock.mock.calls[0][1].method).toBe('POST')
  expect(fetchMock.mock.calls[3][1].method).toBe('DELETE')
})

it('preserves archive quota and corruption errors for the dashboard', async () => {
  vi.stubGlobal('fetch', vi.fn()
    .mockResolvedValueOnce(Response.json({ error: 'Local history is full.' }, { status: 507 }))
    .mockResolvedValueOnce(Response.json({ error: 'The saved report is corrupt.' }, { status: 422 })))
  await expect(saveHistory(id, signal)).rejects.toThrow('Local history is full.')
  await expect(loadInvestigation(id, signal, true)).rejects.toThrow('The saved report is corrupt.')
})
