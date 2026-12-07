import { renderToStaticMarkup } from 'react-dom/server'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import sample from './fixtures/investigation_report.json'
import points from './fixtures/network_locations.geojson?raw'
import lines from './fixtures/network_communications.geojson?raw'
import { checkGeography, loadGeography, loadReport, relationships, reportSchema } from './data'
import { AlertTable, Overview } from './Overview'

const report = reportSchema.parse(sample)
const geography = () => ({ points: JSON.parse(points), lines: JSON.parse(lines) })

describe('engine exports', () => {
  it('validates schema v1 and preserves evidence provenance', () => {
    expect(report.traffic.total_records).toBe(15)
    expect(report.traffic.total_bytes).toBe(9344)
    expect(report.evidence.sources).toHaveLength(2)
    expect(report.evidence.sources[0].sha256).toBe('4caac814883b9bacc3c783664e35d6190a9d52cb694a1e6ab3865eb5ac5a463e')
    expect(report.evidence.sources[0].snapshot?.size_bytes).toBe(718)
  })

  it('rejects unsupported versions and unsafe integer counts', () => {
    expect(reportSchema.safeParse({ ...sample, schema_version: 2 }).success).toBe(false)
    expect(reportSchema.safeParse({
      ...sample, traffic: { ...sample.traffic, total_bytes: Number.MAX_SAFE_INTEGER + 1 },
    }).success).toBe(false)
  })

  it('distinguishes observed graph links from alert-only links', () => {
    const graph = relationships(report)
    expect(graph.nodes).toHaveLength(5)
    expect(graph.observed).toHaveLength(5)
    expect(graph.alertOnly).toHaveLength(1)
    expect(graph.alertOnly[0].source_ip).toBe('192.168.1.50')
  })

  it('rejects a stale or mixed GeoJSON export', () => {
    expect(checkGeography(geography(), report).points.features).toHaveLength(4)
    const wrongBytes = geography()
    wrongBytes.lines.features[0].properties.bytes++
    expect(() => checkGeography(wrongBytes, report)).toThrow('do not match')
    const wrongPoint = geography()
    wrongPoint.points.features[0].geometry.coordinates = [0, 0]
    expect(() => checkGeography(wrongPoint, report)).toThrow('different endpoints')
  })
})

describe('local loader', () => {
  const abort = new AbortController()
  beforeEach(() => vi.unstubAllGlobals())

  it('loads the report and both map exports with relative URLs', async () => {
    vi.stubGlobal('fetch', vi.fn(async (url: string) => new Response(
      url.endsWith('network_locations.geojson') ? points :
        url.endsWith('network_communications.geojson') ? lines : JSON.stringify(sample),
    )))
    const loaded = await loadReport(abort.signal)
    const map = await loadGeography(loaded, abort.signal)
    expect(map.lines.features).toHaveLength(5)
    expect(fetch).toHaveBeenCalledWith(expect.stringMatching(/data\/investigation_report\.json$/),
      expect.objectContaining({ signal: abort.signal, cache: 'no-store' }))
  })

  it('gives readable errors for missing and invalid data', async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(new Response('', { status: 404 }))
      .mockResolvedValueOnce(new Response('<html></html>'))
    vi.stubGlobal('fetch', fetchMock)
    await expect(loadReport(abort.signal)).rejects.toThrow('HTTP 404')
    await expect(loadReport(abort.signal)).rejects.toThrow('valid JSON')
  })
})

describe('overview and alerts', () => {
  it('renders the actual totals and findings', () => {
    const html = renderToStaticMarkup(<Overview report={report} />)
    expect(html).toContain('9,344 bytes')
    expect(html).toContain('192.168.1.50')
    expect(html).toContain('2026-11-04 10:32:04')
  })

  it('renders a no-alert state without fabricating a finding', () => {
    const html = renderToStaticMarkup(<AlertTable alerts={[]} />)
    expect(html).toContain('No port-scan alerts')
    expect(html).not.toContain('<tr')
  })

  it('shows exact UTC observations alongside the unmodified evidence values', () => {
    const alert = reportSchema.parse({
      ...sample,
      port_scan_alerts: [{
        ...report.port_scan_alerts[0],
        first_seen: '1767225600.123456789',
        first_seen_utc: '2026-01-01T00:00:00.123456789Z',
      }],
    }).port_scan_alerts[0]
    const html = renderToStaticMarkup(<AlertTable alerts={[alert]} />)
    expect(html).toContain('2026-01-01 00:00:00.123456789 UTC')
    expect(html).toContain('1767225600.123456789')
  })
})
