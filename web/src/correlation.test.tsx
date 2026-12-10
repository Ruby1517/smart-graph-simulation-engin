import { afterEach, expect, it, vi } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { CorrelationRows } from './CorrelationInvestigation'
import { loadCorrelation, startCorrelation, type CorrelationPage } from './investigationApi'

const id = '509dd318-1e4c-4bed-b673-d0d44f592170'
const time = '2026-01-01T00:00:00.000000001Z'
const event = {
  id: 0, source: 0, line: 7, type: 'http_request', time_utc: time, timestamp: '1767225600.000000001', uid: 'C1',
  origin: '192.0.2.1', responder: '198.51.100.1', protocol: 'HTTP', domain: 'example.test',
  detail: 'GET /<em data-source="evidence">recorded</em>', origin_port: 53000, responder_port: 80,
  answers: [], ttls_seconds: [], supporting_lines: [], last_utc: '', limitation: '', benign: '',
}
const page: CorrelationPage = {
  manifest: [{ source: 0, sensor: 'a', capture: 'b', format: 'http', filename: 'input/0/http.log' }],
  counts: { exact: 0, inferred: 0, ambiguous: 1, unmatched: 0 },
  methodology: 'Methodology', limitations: 'Limits', warnings: [], window_seconds: 60,
  protocols: ['HTTP'], types: ['http_request'], hosts: [], graph: null, total: 1, offset: 0,
  items: [{ event, context: [], association: {
    id: 0, method: 'endpoint_time_window', confidence: 'ambiguous',
    limitation: 'Time proximity', candidate_count: 1, references: [{ ...event, id: 1, line: 8 }],
  } }],
}
afterEach(() => vi.unstubAllGlobals())

it('uploads original file bytes in manifest order, then loads bounded archived correlation filters', async () => {
  const fetchMock = vi.fn()
    .mockResolvedValueOnce(Response.json({ id, status: 'running' }, { status: 202 }))
    .mockResolvedValueOnce(Response.json(page))
  vi.stubGlobal('fetch', fetchMock)
  const signal = new AbortController().signal
  await startCorrelation([
    { file: new File(['first'], 'conn.log'), format: 'conn', sensor: 'sensor-a', capture: 'c1' },
    { file: new File(['second'], 'http.log'), format: 'http', sensor: 'sensor-a', capture: 'c1' },
  ], '60', '5', signal)
  const url = new URL(fetchMock.mock.calls[0][0], 'http://127.0.0.1')
  expect(url.pathname).toBe('/api/investigations/correlate')
  expect(JSON.parse(url.searchParams.get('manifest') ?? '').map((source: { size: number }) => source.size)).toEqual([5, 6])
  expect(await fetchMock.mock.calls[0][1].body.text()).toBe('firstsecond')
  await expect(loadCorrelation(id, {
    view: 'links', source: '0', ip: '', domain: '', protocol: '', type: '', from: time, to: time, confidence: 'ambiguous', offset: 0,
  }, signal, true)).resolves.toEqual(page)
  expect(fetchMock.mock.calls[1][0]).toContain(`/api/history/${id}/correlation?view=links&source=0`)
})

it('renders confidence and evidence references while escaping captured text', () => {
  const output = renderToStaticMarkup(<CorrelationRows data={page} />)
  expect(output).toContain('ambiguous')
  expect(output).toContain('Source 1 (http.log), line 8')
  expect(output).toContain('GET /&lt;em data-source=&quot;evidence&quot;&gt;recorded&lt;/em&gt;')
  expect(output).not.toContain('<em data-source=')
})
