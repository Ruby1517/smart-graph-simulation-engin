import { afterEach, expect, it, vi } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { loadTls, type TlsPage } from './investigationApi'
import { TlsResults } from './TlsInvestigation'

const time = '2026-01-01T00:00:00Z'
const id = '509dd318-1e4c-4bed-b673-d0d44f592170'
const page: TlsPage = {
  total: 1, offset: 0, session_count: 1, certificate_count: 1, finding_count: 0, statistics: {}, limitations: 'Passive metadata',
  sessions: [{
    source: 0, line: 7, time_utc: time, timestamp: '1767225600', uid: 'C1', origin: '192.0.2.1', responder: '198.51.100.1',
    origin_port: 55100, responder_port: 443, server_name: '<em>logged</em>', version: 'TLSv13', cipher: 'TLS_AES_128_GCM_SHA256',
    established: null, resumed: false, subject: '', issuer: '', ja3: '', ja4: '', validation: '', validation_code: null,
  }],
  certificates: [{
    source: 1, line: 6, time_utc: time, timestamp: '1767225600', uid: '', fuid: 'F1', fingerprint: '', subject: '<em>logged</em>',
    issuer: 'Test issuer', serial: '01', not_before_utc: time, not_after_utc: '', key_type: 'rsa',
    key_length: 2048, validation: '', key_algorithm: '', signature_algorithm: '', san_dns: [], san_ip: [], san_uri: ['javascript:void(0)'], san_email: [],
  }],
  findings: [],
  links: [{ session: { source: 0, line: 7 }, method: 'certificate_fuid', confidence: 'exact',
    role: 'server_leaf', references: [{ source: 1, line: 6 }] }],
  context: [{ session: '0/7', method: 'dns_answer_ttl', confidence: 'ambiguous',
    limitation: 'Shared DNS answer', references: [{ source: 2, line: 12, domain: 'example.test', uid: '', time_utc: time }] }],
}
afterEach(() => vi.unstubAllGlobals())

it('reads the paginated archived TLS profile', async () => {
  const fetch = vi.fn().mockResolvedValue(Response.json(page))
  vi.stubGlobal('fetch', fetch)
  await expect(loadTls(id, 'certificates', 'example.test', 20, new AbortController().signal, true)).resolves.toEqual(page)
  expect(fetch.mock.calls[0][0]).toContain(`/api/history/${id}/tls?view=certificates&q=example.test&offset=20`)
})

it('renders logged names, subject and SAN text safely and preserves unknown establishment', () => {
  const sources = [{ filename: 'input/0/ssl.log' }, { filename: 'input/1/x509.log' }]
  const sessions = renderToStaticMarkup(<TlsResults page={page} sources={sources} view="sessions" />)
  expect(sessions).toContain('&lt;em&gt;logged&lt;/em&gt;')
  expect(sessions).not.toContain('<em>logged</em>')
  expect(sessions).toContain('Establishment unknown')
  expect(sessions).toContain('Source 2 (x509.log), line 6')
  expect(sessions).toContain('ambiguous')
  expect(sessions).not.toContain('JA3 ')
  const certs = renderToStaticMarkup(<TlsResults page={page} sources={sources} view="certificates" />)
  expect(certs).toContain('javascript:void(0)')
  expect(certs).not.toContain('href="javascript:')
  expect(certs).toContain(time)
})
