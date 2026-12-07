import { afterEach, expect, it, vi } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { DnsResults } from './DnsInvestigation'
import { loadDns, startInvestigation } from './investigationApi'

const id = '509dd318-1e4c-4bed-b673-d0d44f592170'
const signal = new AbortController().signal
const time = '2026-01-01T00:00:03.000000001Z'
const data = {
  source_index: 0, total: 25, finding_total: 1,
  settings: {
    window_seconds: 60, query_rate: 100, failures: 10, distinct_subdomains: 20,
    label_length: 18, label_digits: 4, low_ttl_seconds: 30, changing_addresses: 4, txt_queries: 10,
  },
  hosts: [{ name: '2001:db8::20', records: 25 }],
  responses: [{ name: 'NOERROR', records: 25 }],
  observations: [{
    line: 108, timestamp: '1767225603.000000001', time_utc: time, source_ip: '2001:db8::20',
    resolver_ip: '192.0.2.53', query: 'files.cdn.test', domain: 'files.cdn.test', query_type: 'A',
    response_code: 'NOERROR', answers: ['198.51.100.12'], ttls_seconds: ['20'],
  }],
  findings: [{
    rule: 'low_ttl_answer_rotation', source_ip: '2001:db8::20', resolver_ip: '192.0.2.53', domain: 'files.cdn.test',
    metric: 'distinct low-TTL IP answers', value: 4, threshold: 4, benign_explanation: 'CDN traffic can rotate answers.',
    first_seen_utc: '2026-01-01T00:00:02.000000001Z', last_seen_utc: time, lines: [107, 108],
  }],
}

afterEach(() => vi.unstubAllGlobals())

it('uploads DNS without port-scan settings and reads filtered archived DNS pages', async () => {
  const fetchMock = vi.fn()
    .mockResolvedValueOnce(Response.json({ id, status: 'running' }, { status: 202 }))
    .mockResolvedValueOnce(Response.json(data))
    .mockResolvedValueOnce(Response.json({ ...data, observations: [{ ...data.observations[0], time_utc: 'yesterday' }] }))
  vi.stubGlobal('fetch', fetchMock)
  const file = new File(['synthetic'], 'dns.log')
  await startInvestigation(file, { format: 'zeek-dns', threshold: '5', window: '60' }, signal)
  const upload = new URL(fetchMock.mock.calls[0][0], 'http://127.0.0.1')
  expect(Object.fromEntries(upload.searchParams)).toEqual({ filename: 'dns.log', format: 'zeek-dns', window: '60' })
  expect(fetchMock.mock.calls[0][1].body).toBe(file)
  await expect(loadDns(id, 'files.cdn.test', 20, 0, signal, true)).resolves.toEqual(data)
  expect(fetchMock.mock.calls[1][0]).toBe(`/api/history/${id}/dns?q=files.cdn.test&offset=20&findingOffset=0`)
  await expect(loadDns(id, '', 0, 0, signal)).rejects.toThrow('unexpected response')
})

it('renders DNS distributions, precise UTC timestamps, and evidence-linked indicators', () => {
  const nothing = () => {}
  const html = renderToStaticMarkup(<DnsResults data={data} source="input/dns.log" offset={20} findingOffset={0}
    onPage={nothing} onFindingPage={nothing} />)
  for (const text of ['input/dns.log', 'UTC timeline', time, '1767225603.000000001', '2001:db8::20', 'NOERROR',
    '107, 108', 'Threshold', 'Low TTL and changing answers', 'CDN traffic can rotate answers.', 'Next observations']) {
    expect(html).toContain(text)
  }
})
