import { afterEach, expect, it, vi } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { HttpResults } from './HttpInvestigation'
import { loadHttp, startInvestigation, type HttpPage } from './investigationApi'

const id = '509dd318-1e4c-4bed-b673-d0d44f592170'
const utc = '2026-01-01T00:00:00.000000001Z'
const query = { domain: 'files.example.test', uri: '/<em>sample</em>', offset: 0, findingOffset: 0 }
const data: HttpPage = {
  source_index: 0, total: 1, finding_total: 1, limitations: 'Capture limitations',
  settings: { window_seconds: 60, period_tolerance_ms: 100, minimum_user_agents: 20 },
  request: { bytes: '0', known: 1, missing: 0, zero: 1 },
  response: { bytes: '0', known: 0, missing: 1, zero: 0 },
  distributions: {
    methods: [{ name: 'POST', records: 1 }],
    statuses: [{ name: '201', records: 1 }],
    hosts: [], agents: [], domains: [], uris: [],
  },
  minutes: [{ minute_utc: '2026-01-01T00:00:00Z', records: 1 }],
  observations: [{
    line: 17, uid: 'C-demo', timestamp: '1767225600.000000001', time_utc: utc,
    source_ip: '192.0.2.1', destination_ip: '198.51.100.80', source_port: 50000, destination_port: 80,
    method: 'POST', host: 'files.example.test', domain: 'files.example.test', uri: query.uri,
    referrer: 'javascript:void(0)', user_agent: '<strong data-evidence="sample">Recorded agent</strong>', status_code: 201,
    request_body_bytes: '0', response_body_bytes: null, request_mime_types: ['text/plain'], response_mime_types: [],
  }],
  findings: [{
    rule: 'rare_user_agent', source_ip: '192.0.2.1', target: '', uri: '', user_agent: 'Demo',
    metric: 'capture-wide occurrences', value: '1', threshold: '1', comparison: 'at_most',
    first_seen_utc: utc, last_seen_utc: utc, lines: [17], limitation: 'Capture-only comparison',
    benign_explanation: 'A new test client can account for this.',
  }],
}

afterEach(() => vi.unstubAllGlobals())

it('uses the HTTP upload format and sends independent archived domain and URI filters', async () => {
  const fetchMock = vi.fn()
    .mockResolvedValueOnce(Response.json({ id, status: 'running' }, { status: 202 }))
    .mockResolvedValueOnce(Response.json(data))
  vi.stubGlobal('fetch', fetchMock)
  const signal = new AbortController().signal
  await startInvestigation(new File(['synthetic'], 'http.log'), { format: 'zeek-http', threshold: '5', window: '60' }, signal)
  const uploads = new URL(fetchMock.mock.calls[0][0], 'http://127.0.0.1')
  expect(Object.fromEntries(uploads.searchParams)).toEqual({ filename: 'http.log', format: 'zeek-http', window: '60' })
  await expect(loadHttp(id, query, signal, true)).resolves.toEqual(data)
  expect(fetchMock.mock.calls[1][0]).toContain(`/api/history/${id}/http?domain=files.example.test&uri=%2F%3Cem%3Esample%3C%2Fem%3E`)
})

it('renders captured values as text and distinguishes zero from unavailable body bytes', () => {
  const html = renderToStaticMarkup(<HttpResults data={data} source="input/http.log" query={query} onPage={() => {}} />)
  expect(html).toContain('&lt;strong data-evidence=&quot;sample&quot;&gt;Recorded agent&lt;/strong&gt;')
  expect(html).toContain('/&lt;em&gt;sample&lt;/em&gt;')
  expect(html).not.toContain('<strong data-evidence=')
  expect(html).not.toContain('href="javascript:')
  expect(html).toContain('UID C-demo')
  expect(html).toContain(utc)
  expect(html).toContain('1 zero')
  expect(html).toContain('1 unavailable')
  expect(html).toContain('Sample lines 17')
  expect(html).toContain('<meter')
})
