import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createInterface } from 'node:readline'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { chromium } from 'playwright-core'

const webDirectory = fileURLToPath(new URL('../', import.meta.url))
const evidencePath = fileURLToPath(new URL('../../data/network_traffic.csv', import.meta.url))
const filename = 'network_traffic.csv'

async function startDashboard(historyDirectory, binary) {
  const child = spawn(process.execPath, ['--input-type=module', '-e', `
    import { createServer } from 'vite'
    const server = await createServer({ server: { host: '127.0.0.1', port: 0 } })
    process.on('SIGTERM', async () => { await server.close(); process.exit(0) })
    await server.listen()
    console.log('DASHBOARD_PORT=' + server.httpServer.address().port)
  `], {
    cwd: webDirectory,
    env: { ...process.env, GRAPH_HISTORY_DIR: historyDirectory, GRAPH_BINARY: binary },
    stdio: ['ignore', 'pipe', 'inherit'],
  })
  const exited = once(child, 'exit')
  const lines = createInterface({ input: child.stdout })
  const startupTimeout = setTimeout(() => child.kill('SIGTERM'), 10_000)
  try {
    for await (const line of lines) {
      const port = /^DASHBOARD_PORT=(\d+)$/.exec(line)?.[1]
      if (port) return {
        url: `http://127.0.0.1:${port}/`,
        async stop() {
          child.kill('SIGTERM')
          await exited
        },
      }
    }
    throw new Error('Vite exited before reporting its port. Build the graph target before running this test.')
  } finally {
    clearTimeout(startupTimeout)
    lines.close()
  }
}

test('Chrome saves, searches, reopens and deletes an investigation across service restarts', { timeout: 60_000 }, async () => {
  const directory = await mkdtemp(join(tmpdir(), 'graph-history-chrome-'))
  const engine = fileURLToPath(new URL('../../build/graph', import.meta.url))
  const missingEngine = join(directory, 'unavailable-engine')
  let service
  let browser
  try {
    service = await startDashboard(directory, engine)
    browser = await chromium.launch({ channel: 'chrome', chromiumSandbox: true })
    const page = await browser.newPage()
    page.setDefaultTimeout(8_000)
    const button = name => page.getByRole('button', { name, exact: true })
    const nav = name => page.getByRole('navigation').getByRole('link', { name, exact: true })
    const search = page.getByRole('searchbox', { name: 'Search history' })

    await page.goto(service.url)
    await nav('New Investigation').click()
    await page.getByLabel('Evidence file').setInputFiles(evidencePath)
    await button('Start analysis').click()
    await button('View results').click()
    await nav('Investigation Reports').click()
    const download = page.getByRole('link', { name: 'Download full JSON' })
    const livePath = await download.getAttribute('href')
    const [id] = /[a-f0-9-]{36}/.exec(livePath)
    const archivePath = `/api/history/${id}`

    const liveReport = await page.request.get(new URL(livePath, service.url).href)
    assert.equal(liveReport.status(), 200)
    const liveBytes = await liveReport.body()
    const digest = createHash('sha256').update(await readFile(evidencePath)).digest('hex')
    assert.equal(JSON.parse(liveBytes).evidence.sources[0].sha256, digest)

    // Exercise how the dashboard handles a full archive. Backend tests exercise the actual quotas.
    const saveURL = new URL(archivePath, service.url).href
    await page.route(saveURL, route => route.fulfill({
      status: 507, json: { error: 'Local history is full. Delete a saved investigation to free space.' },
    }))
    await button('Save to history').click()
    await page.getByRole('alert').filter({ hasText: 'Local history is full.' }).waitFor()
    await page.unroute(saveURL)
    await button('Save to history').click()
    await page.getByText('Saved investigation', { exact: true }).waitFor()

    await service.stop()
    service = await startDashboard(directory, missingEngine)
    await page.goto(new URL('?restart=1#history', service.url).href)
    const row = page.getByRole('listitem').filter({ hasText: filename })
    await row.waitFor()
    const list = await page.request.get(new URL('/api/history', service.url).href)
    const { entries: [entry] } = await list.json()
    for (const query of ['NETWORK_TRAFFIC', '192.168.1.20', entry.createdAt.slice(0, 10)]) {
      const response = page.waitForResponse(response => new URL(response.url()).searchParams.get('q') === query)
      await search.fill(query)
      assert.equal((await response).status(), 200)
      await row.waitFor()
    }
    await search.fill('no-such-filename')
    await page.getByText('No matching investigations', { exact: true }).waitFor()
    await search.clear()
    await button('Open report').click()
    assert.equal(await download.getAttribute('href'), archivePath + '/report')
    const archived = await page.request.get(new URL(archivePath + '/report', service.url).href)
    assert.equal(archived.status(), 200)
    assert.deepEqual(await archived.body(), liveBytes)
    await page.getByText(digest, { exact: true }).waitFor()

    await service.stop()
    const db = new DatabaseSync(join(directory, 'history.sqlite'))
    try {
      db.prepare('UPDATE investigations SET report = ? WHERE id = ?').run(Buffer.from('{}'), id)
    } finally {
      db.close()
    }
    service = await startDashboard(directory, missingEngine)
    await page.goto(new URL('?restart=2#history', service.url).href)
    await button('Open report').click()
    await page.getByRole('alert').filter({ hasText: 'The saved report is corrupt.' }).waitFor()
    await nav('History').click()
    await button('Delete').click()
    await page.getByText('Delete this saved investigation?', { exact: true }).waitFor()
    await button('Cancel').click()
    await row.waitFor()
    await button('Delete').click()
    await button('Delete permanently').click()
    await page.getByText('No saved investigations', { exact: true }).waitFor()
    await page.reload()
    await page.getByText('No saved investigations', { exact: true }).waitFor()
    assert.equal((await page.request.get(new URL(archivePath + '/report', service.url).href)).status(), 404)
  } finally {
    try {
      await browser?.close()
    } finally {
      try {
        await service?.stop()
      } finally {
        await rm(directory, { recursive: true, force: true })
      }
    }
  }
})

test('Chrome uploads DNS evidence and filters the UTC timeline and findings', { timeout: 60_000 }, async () => {
  const directory = await mkdtemp(join(tmpdir(), 'graph-dns-chrome-'))
  const engine = fileURLToPath(new URL('../../build/graph', import.meta.url))
  let service
  let browser
  try {
    service = await startDashboard(directory, engine)
    browser = await chromium.launch({ channel: 'chrome', chromiumSandbox: true })
    const page = await browser.newPage()
    page.setDefaultTimeout(8_000)
    await page.goto(service.url)
    const navigation = page.getByRole('navigation')
    await navigation.getByRole('link', { name: 'New Investigation' }).click()
    const sample = new URL('../../tests/fixtures/dns/synthetic.tsv', import.meta.url)
    await page.getByLabel('Evidence file').setInputFiles({
      name: 'dns.log', mimeType: 'text/plain', buffer: await readFile(sample),
    })
    assert.equal(await page.getByLabel('Input format').inputValue(), 'zeek-dns')
    assert.equal(await page.getByLabel('Distinct port threshold').count(), 0)
    await page.getByRole('button', { name: 'Start analysis' }).click()
    await page.getByRole('button', { name: 'View results' }).click()
    await page.getByRole('heading', { name: 'UTC timeline' }).waitFor()
    await page.getByRole('button', { name: 'Next observations' }).click()
    await page.getByText('21–40 of 111').waitFor()
    await page.getByRole('searchbox', { name: 'Filter by domain' }).fill('files.cdn.test')
    await page.getByRole('button', { name: 'Filter', exact: true }).click()
    await page.getByText('2 observations.', { exact: false }).waitFor()
    await page.getByText('2026-01-01T00:00:02.000000001Z', { exact: false }).first().waitFor()
    await page.getByRole('heading', { name: 'Low TTL and changing answers' }).waitFor()
    await page.getByText('Sample lines 107, 108', { exact: false }).waitFor()
    await page.getByRole('button', { name: 'Save to history' }).click()
    await page.getByText('Saved investigation', { exact: true }).waitFor()
    await page.getByRole('heading', { name: 'UTC timeline' }).waitFor()
  } finally {
    try {
      await browser?.close()
    } finally {
      try {
        await service?.stop()
      } finally {
        await rm(directory, { recursive: true, force: true })
      }
    }
  }
})

test('Chrome investigates HTTP, renders logged strings as text, and reopens an archived report after restart', { timeout: 60_000 }, async () => {
  const directory = await mkdtemp(join(tmpdir(), 'graph-http-chrome-'))
  const engine = fileURLToPath(new URL('../../build/graph', import.meta.url))
  const sample = new URL('../../tests/fixtures/http/synthetic.tsv', import.meta.url)
  let service
  let browser
  try {
    service = await startDashboard(directory, engine)
    browser = await chromium.launch({ channel: 'chrome', chromiumSandbox: true })
    const page = await browser.newPage()
    page.setDefaultTimeout(8_000)
    const nav = name => page.getByRole('navigation').getByRole('link', { name, exact: true })
    const button = name => page.getByRole('button', { name, exact: true })
    const title = name => page.getByRole('heading', { name, exact: true })
    const filter = async (domain, uri) => {
      await page.getByRole('searchbox', { name: 'Filter by domain' }).fill(domain)
      await page.getByRole('searchbox', { name: 'Filter by URI' }).fill(uri)
      await button('Filter').click()
    }

    await page.goto(service.url)
    await nav('New Investigation').click()
    const source = await readFile(sample)
    const digest = createHash('sha256').update(source).digest('hex')
    await page.getByLabel('Evidence file').setInputFiles({ name: 'http.log', mimeType: 'text/plain', buffer: source })
    assert.equal(await page.getByLabel('Input format').inputValue(), 'zeek-http')
    assert.equal(await page.getByLabel('Distinct port threshold').count(), 0)
    await button('Start analysis').click()
    await button('View results').click()
    await title('HTTP Investigation').waitFor()
    await title('HTTP methods').waitFor()
    await title('HTTP status codes').waitFor()
    await button('Next observations').click()
    await page.getByText('21–40 of 110').waitFor()
    await filter('FILES.EXAMPLE.TEST', '/upload')
    await title('Large request body').waitFor()
    await page.getByText('UID CHttp109', { exact: true }).waitFor()
    await page.getByText('User-Agent <strong data-evidence="sample">Recorded agent</strong>', { exact: true }).waitFor()
    assert.equal(await page.locator('strong[data-evidence]').count(), 0)
    assert.equal(await page.locator('a[href^="javascript:"]').count(), 0)
    await nav('Investigation Reports').click()
    const download = page.getByRole('link', { name: 'Download full JSON' })
    const livePath = await download.getAttribute('href')
    const live = await (await page.request.get(new URL(livePath, service.url).href)).body()
    assert.equal(JSON.parse(live).evidence.sources[0].sha256, digest)
    await button('Save to history').click()
    await page.getByText('Saved investigation', { exact: true }).waitFor()

    await service.stop()
    service = await startDashboard(directory, join(directory, 'unavailable-engine'))
    await page.goto(new URL('?http-restart=1#history', service.url).href)
    await button('Open report').click()
    const archivedPath = await download.getAttribute('href')
    assert.match(archivedPath, /^\/api\/history\//)
    assert.deepEqual(await (await page.request.get(new URL(archivedPath, service.url).href)).body(), live)
    await nav('HTTP Investigation').click()
    await filter('files.example.test', '/preview/')
    await page.getByText('/preview/<em>sample</em>', { exact: false }).first().waitFor()
    assert.equal(await page.locator('td.http-evidence em').count(), 0)
    assert.deepEqual(await readFile(sample), source)
  } finally {
    try {
      await browser?.close()
    } finally {
      try {
        await service?.stop()
      } finally {
        await rm(directory, { recursive: true, force: true })
      }
    }
  }
})

test('Chrome correlates three Zeek logs, filters evidence, inspects a typed graph and reopens the archive', { timeout: 60_000 }, async () => {
  const directory = await mkdtemp(join(tmpdir(), 'graph-correlation-chrome-'))
  const engine = fileURLToPath(new URL('../../build/graph', import.meta.url))
  const screenshots = process.env.GRAPH_CORRELATION_SCREENSHOTS
  let service
  let browser
  try {
    service = await startDashboard(directory, engine)
    browser = await chromium.launch({ channel: 'chrome', chromiumSandbox: true })
    const page = await browser.newPage({ viewport: { width: 1440, height: 1450 } })
    page.setDefaultTimeout(10_000)
    const nav = name => page.getByRole('navigation').getByRole('link', { name, exact: true })
    const button = name => page.getByRole('button', { name, exact: true })
    const title = name => page.getByRole('heading', { name, exact: true })
    const source = n => page.getByRole('group', { name: `Evidence source ${n}`, exact: true })
    async function capture(name) {
      if (screenshots) {
        await page.evaluate(() => window.scrollTo(0, 0))
        await page.screenshot({ path: join(screenshots, name), animations: 'disabled' })
      }
    }

    await page.goto(service.url)
    await nav('New Investigation').click()
    await button('Multi-source').click()
    await button('Add evidence source').click()
    for (const [index, filename] of ['conn-a.tsv', 'dns.tsv', 'http.tsv'].entries()) {
      const group = source(index + 1)
      const fixture = new URL(`../../tests/fixtures/correlation/${filename}`, import.meta.url)
      await group.getByLabel('File').setInputFiles(fileURLToPath(fixture))
      await group.getByLabel('Sensor ID').fill('sensor-a')
      await group.getByLabel('Capture ID').fill('capture-1')
    }
    await page.getByLabel('Connection port threshold').fill('2')
    await button('Start correlation').click()
    await button('View correlation results').click()
    await title('UTC event timeline').waitFor()
    await capture('01-investigation-timeline.png')
    await button('Next entries').click()
    await page.getByText(/^21–/).waitFor()
    await page.getByLabel('Evidence source', { exact: true }).selectOption('2')
    await page.getByLabel('Event type').selectOption('http_request')
    await button('Apply filters').click()
    await page.getByText('GET /first/<em>evidence</em> · 200', { exact: true }).waitFor()
    assert.equal(await page.locator('.correlation-table em').count(), 0)
    await button('Clear filters').click()
    await title('UTC event timeline').waitFor()

    await button('Correlation Explorer').click()
    await page.getByLabel('Confidence').selectOption('exact')
    await button('Apply filters').click()
    await page.getByText('Scoped UID', { exact: true }).first().waitFor()
    await capture('02-correlation-explorer.png')
    await button('Host Investigation').click()
    await title('Host activity').waitFor()
    await page.getByRole('button', { name: /^192\.0\.2\.10 · / }).click()
    await title('UTC event timeline').waitFor()
    assert.equal(await page.getByLabel('IP address').inputValue(), '192.0.2.10')
    await button('Clear filters').click()
    await title('Host activity').waitFor()

    await button('Evidence Graph').click()
    await page.getByLabel('Confidence').selectOption('exact')
    await button('Apply filters').click()
    const canvas = page.getByRole('img', { name: 'Interactive evidence graph' })
    await canvas.locator('canvas').first().waitFor()
    await button('Fit graph').click()
    await page.getByRole('cell', { name: 'sensor_capture_uid', exact: true }).first().waitFor()
    await capture('03-evidence-graph.png')

    await nav('Investigation Reports').click()
    const download = page.getByRole('link', { name: 'Download full JSON' })
    const livePath = await download.getAttribute('href')
    const live = await (await page.request.get(new URL(livePath, service.url).href)).body()
    const report = JSON.parse(live)
    for (const [index, filename] of ['conn-a.tsv', 'dns.tsv', 'http.tsv'].entries()) {
      const bytes = await readFile(new URL(`../../tests/fixtures/correlation/${filename}`, import.meta.url))
      assert.equal(report.evidence.sources[index].sha256, createHash('sha256').update(bytes).digest('hex'))
    }
    await button('Save to history').click()
    await page.getByText('Saved investigation', { exact: true }).waitFor()

    await service.stop()
    service = await startDashboard(directory, join(directory, 'unavailable-engine'))
    await page.goto(new URL('?correlation-restart=1#history', service.url).href)
    await button('Open report').click()
    const archivePath = await download.getAttribute('href')
    assert.match(archivePath, /^\/api\/history\//)
    assert.deepEqual(await (await page.request.get(new URL(archivePath, service.url).href)).body(), live)
    await nav('Investigation Timeline').click()
    await title('UTC event timeline').waitFor()
  } finally {
    try { await browser?.close() }
    finally {
      try { await service?.stop() }
      finally { await rm(directory, { recursive: true, force: true }) }
    }
  }
})

test('Chrome profiles TLS and certificate evidence with scoped connection and DNS context', { timeout: 60_000 }, async () => {
  const directory = await mkdtemp(join(tmpdir(), 'graph-tls-chrome-'))
  const engine = fileURLToPath(new URL('../../build/graph', import.meta.url))
  const screenshots = process.env.GRAPH_TLS_SCREENSHOTS
  let service
  let browser
  try {
    service = await startDashboard(directory, engine)
    browser = await chromium.launch({ channel: 'chrome', chromiumSandbox: true })
    const page = await browser.newPage({ viewport: { width: 1440, height: 1150 } })
    page.setDefaultTimeout(10_000)
    const button = name => page.getByRole('button', { name, exact: true })
    const title = name => page.getByRole('heading', { name, exact: true })
    const nav = name => page.getByRole('navigation').getByRole('link', { name, exact: true })
    const fixtures = [['tls/ssl.tsv', 'ssl'], ['tls/x509.tsv', 'x509'], ['tls/conn.tsv', 'conn'], ['correlation/dns.tsv', 'dns']]
    async function capture(name) {
      if (!screenshots) return
      await page.evaluate(() => window.scrollTo(0, 0))
      await page.screenshot({ path: join(screenshots, name), animations: 'disabled' })
    }

    await page.goto(service.url)
    await nav('New Investigation').click()
    await button('Multi-source').click()
    await button('Add evidence source').click()
    await button('Add evidence source').click()
    for (const [index, [fixture, kind]] of fixtures.entries()) {
      const scope = page.getByRole('group', { name: `Evidence source ${index + 1}`, exact: true })
      await scope.getByLabel('File').setInputFiles(fileURLToPath(new URL(`../../tests/fixtures/${fixture}`, import.meta.url)))
      await scope.getByLabel('Zeek log type').selectOption(kind)
      await scope.getByLabel('Sensor ID').fill('sensor-tls')
      await scope.getByLabel('Capture ID').fill('capture-1')
    }
    await button('Start correlation').click()
    await button('View correlation results').click()
    await nav('TLS Investigation').click()
    await title('TLS UTC timeline').waitFor()
    await button('Next sessions').click()
    await page.getByText('21–25 of 25').waitFor()
    const input = page.getByRole('searchbox', { name: 'Filter by server name or certificate' })
    await input.fill('web.example.test')
    await button('Apply TLS filter').click()
    await page.getByText('UID CWeb', { exact: true }).waitFor()
    await page.getByText(/Scoped connection UID/).waitFor()
    await page.getByText(/DNS answer and TTL/).waitFor()
    await capture('01-tls-context.png')

    await button('Certificate explorer').click()
    await title('Certificate inventory').waitFor()
    await page.getByText('CN=<em>Recorded certificate</em>', { exact: true }).waitFor()
    assert.equal(await page.locator('td em').count(), 0)
    await capture('02-certificate-explorer.png')
    await input.clear()
    await button('Apply TLS filter').click()
    await button('TLS findings').click()
    await title('TLS indicators').waitFor()
    await title('Certificate outside validity at session time').first().waitFor()
    await capture('03-tls-findings.png')

    await nav('Investigation Timeline').click()
    await button('Evidence Graph').click()
    await page.getByLabel('Domain', { exact: true }).fill('web.example.test')
    await page.getByLabel('Confidence').selectOption('exact')
    await button('Apply filters').click()
    await page.getByRole('cell', { name: 'certificate_identifiers', exact: true }).waitFor()
    await page.getByRole('img', { name: 'Interactive evidence graph' }).locator('canvas').first().waitFor()
    if (screenshots) {
      await page.getByRole('img', { name: 'Interactive evidence graph' }).locator('..')
        .screenshot({ path: join(screenshots, '04-tls-evidence-graph.png'), animations: 'disabled' })
    }

    await nav('Investigation Reports').click()
    const download = page.getByRole('link', { name: 'Download full JSON' })
    const path = await download.getAttribute('href')
    const live = await (await page.request.get(new URL(path, service.url).href)).body()
    const report = JSON.parse(live)
    for (const [i, [fixture]] of fixtures.entries()) {
      const bytes = await readFile(new URL(`../../tests/fixtures/${fixture}`, import.meta.url))
      assert.equal(report.evidence.sources[i].sha256, createHash('sha256').update(bytes).digest('hex'))
    }
    await button('Save to history').click()
    await page.getByText('Saved investigation', { exact: true }).waitFor()
    await service.stop()
    service = await startDashboard(directory, join(directory, 'unavailable-engine'))
    await page.goto(new URL('?tls-restart=1#history', service.url).href)
    await button('Open report').click()
    const archived = await download.getAttribute('href')
    assert.deepEqual(await (await page.request.get(new URL(archived, service.url).href)).body(), live)
    await nav('TLS Investigation').click()
    await title('TLS UTC timeline').waitFor()
  } finally {
    try { await browser?.close() }
    finally {
      try { await service?.stop() }
      finally { await rm(directory, { recursive: true, force: true }) }
    }
  }
})
