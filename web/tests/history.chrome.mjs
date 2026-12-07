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
