import { createHash } from 'node:crypto'
import { closeSync, constants, lstatSync, mkdirSync, openSync, realpathSync } from 'node:fs'
import { homedir } from 'node:os'
import { isAbsolute, join, relative, sep } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { MAX_REPORT_BYTES, MAX_RESULT_RESPONSE_BYTES } from '../investigation-limits.mjs'

const formatVersion = 1
const mebibyte = 1024 * 1024
export const historyIdPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/

export class HistoryError extends Error {
  constructor(status, message) { super(message); this.status = status }
}

export function reportDigest(bytes) {
  return createHash('sha256').update(bytes).digest('hex')
}

function defaultDirectory() {
  const base = process.platform === 'darwin'
    ? join(homedir(), 'Library', 'Application Support')
    : isAbsolute(process.env.XDG_DATA_HOME || '') ? process.env.XDG_DATA_HOME : join(homedir(), '.local', 'share')
  return process.env.GRAPH_HISTORY_DIR || join(base, 'smart-graph', 'history')
}

function isPrivate(stat) {
  return stat.uid === process.getuid() && (stat.mode & 0o077) === 0
}

function rejectServedDirectory(directory, servedDirectories) {
  for (const root of servedDirectories) {
    let resolvedRoot
    try {
      resolvedRoot = realpathSync(root)
    } catch (error) {
      if (error.code !== 'ENOENT') throw error
      resolvedRoot = root
    }
    const fromRoot = relative(resolvedRoot, directory)
    if (!isAbsolute(fromRoot) && fromRoot !== '..' && !fromRoot.startsWith('..' + sep)) {
      throw new HistoryError(503, 'Store local history outside directories served by the dashboard.')
    }
  }
}

function prepareDatabasePath(directory, servedDirectories) {
  if (!isAbsolute(directory)) throw new HistoryError(503, 'GRAPH_HISTORY_DIR must be an absolute path.')
  mkdirSync(directory, { recursive: true, mode: 0o700 })
  rejectServedDirectory(realpathSync(directory), servedDirectories)
  const directoryInfo = lstatSync(directory)
  if (!directoryInfo.isDirectory() || !isPrivate(directoryInfo)) {
    throw new HistoryError(503, 'History requires a private directory owned by the current user.')
  }

  const path = join(directory, 'history.sqlite')
  try {
    closeSync(openSync(path, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW, 0o600))
  } catch (error) {
    if (error.code !== 'EEXIST') throw error
  }

  for (const name of ['history.sqlite', 'history.sqlite-journal', 'history.sqlite-wal', 'history.sqlite-shm']) {
    try {
      const info = lstatSync(join(directory, name))
      if (!info.isFile() || info.nlink !== 1 || !isPrivate(info)) {
        throw new HistoryError(503, 'History storage contains an unsafe file.')
      }
    } catch (error) {
      if (error.code !== 'ENOENT' || name === 'history.sqlite') throw error
    }
  }
  return path
}

const normalize = value => value.normalize('NFKC').toLowerCase()

function searchIps(report, geojson) {
  return [...new Set([
    ...Object.keys(report.traffic.source_ip_counts),
    ...(report.tls?.sessions ?? []).flatMap(row => [row.origin, row.responder]),
    ...(report.correlation?.events ?? []).flatMap(row => [row.origin, row.responder]),
    ...(report.dns?.observations ?? []).flatMap(row => [row.source_ip, row.resolver_ip]),
    ...(report.http?.observations ?? []).flatMap(row => [row.source_ip, row.destination_ip]),
    ...[...report.port_scan_alerts, ...report.geography.traffic_summaries]
      .flatMap(item => [item.source_ip, item.destination_ip]),
    ...geojson.points.features.map(item => item.properties.ip),
    ...geojson.lines.features.flatMap(item => [item.properties.sourceIP, item.properties.destinationIP]),
  ])].filter(value => typeof value === 'string').join('\n')
}

function toEntry(row) {
  let sources
  try {
    sources = JSON.parse(row.sources)
    if (!Array.isArray(sources) || sources.length === 0 ||
        sources.some(source => typeof source?.filename !== 'string' ||
          !/^[0-9a-f]{64}$/.test(source.sha256)) ||
        ![row.created_at, row.saved_at, row.generated_at].every(value =>
          /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/.test(value) && Number.isFinite(Date.parse(value))) ||
        ![row.records, row.alerts, row.payload_bytes].every(value => Number.isSafeInteger(value) && value >= 0)) {
      throw new Error('Invalid archive metadata')
    }
  } catch {
    return { id: row.id, corrupt: true }
  }
  return {
    id: row.id, createdAt: row.created_at, savedAt: row.saved_at, generatedAt: row.generated_at,
    sources, records: row.records, alerts: row.alerts, sizeBytes: row.payload_bytes, corrupt: false,
  }
}

function validId(id) {
  if (!historyIdPattern.test(id)) throw new HistoryError(404, 'Unknown investigation ID.')
}

export function createHistory({
  directory = defaultDirectory(), servedDirectories = [], maxEntries = 30, maxBytes = 128 * mebibyte,
} = {}) {
  let database
  const usageSql = 'SELECT count(*) AS entries, coalesce(sum(payload_bytes), 0) AS bytes FROM investigations'

  function openDatabase() {
    if (database) return database
    let connection
    try {
      connection = new DatabaseSync(prepareDatabasePath(directory, servedDirectories))
      connection.exec('PRAGMA busy_timeout=3000; PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA secure_delete=ON;')
      const version = connection.prepare('PRAGMA user_version').get().user_version
      if (version !== 0 && version !== formatVersion) {
        throw new HistoryError(503, 'This version of the dashboard cannot read the local history format.')
      }
      if (version === 0) {
        connection.exec(`
          PRAGMA auto_vacuum=FULL;
          BEGIN IMMEDIATE;
          CREATE TABLE IF NOT EXISTS investigations (
            id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            saved_at TEXT NOT NULL,
            generated_at TEXT NOT NULL,
            sources TEXT NOT NULL,
            filenames_search TEXT NOT NULL,
            ips_search TEXT NOT NULL,
            report BLOB NOT NULL,
            report_sha256 TEXT NOT NULL,
            geojson TEXT NOT NULL,
            geojson_sha256 TEXT NOT NULL,
            records INTEGER NOT NULL CHECK (records >= 0),
            alerts INTEGER NOT NULL CHECK (alerts >= 0),
            payload_bytes INTEGER NOT NULL CHECK (payload_bytes >= length(report))
          ) STRICT;
          PRAGMA user_version=${formatVersion};
          COMMIT;
        `)
      }
      const { page_size: pageSize } = connection.prepare('PRAGMA page_size').get()
      const pageCount = Math.ceil((maxBytes + 16 * mebibyte) / pageSize)
      connection.exec(`PRAGMA max_page_count=${pageCount}`)
      database = connection
      return database
    } catch (error) {
      connection?.close()
      throw error
    }
  }

  function use(operation) {
    try {
      return operation(openDatabase())
    } catch (error) {
      if (error instanceof HistoryError) throw error
      const sqliteCode = error.errcode & 0xff
      if (sqliteCode === 5 || sqliteCode === 6) {
        throw new HistoryError(503, 'Local history is busy. Try again.')
      }
      if (sqliteCode === 13) throw new HistoryError(507, 'Local history is full. Delete a saved investigation to free space.')
      throw new HistoryError(503, 'Local history could not be read or written. Check the database and its permissions.')
    }
  }

  return {
    list(search) {
      const query = normalize(search.trim())
      return use(db => {
        const entries = db.prepare(`
          SELECT id, created_at, saved_at, generated_at, sources, records, alerts, payload_bytes
          FROM investigations
          WHERE ? = '' OR instr(filenames_search, ?) > 0 OR instr(ips_search, ?) > 0
            OR instr(created_at, ?) > 0 OR instr(saved_at, ?) > 0 OR instr(generated_at, ?) > 0
          ORDER BY saved_at DESC, id DESC
          LIMIT ?
        `).all(query, query, query, query, query, query, maxEntries)
          .filter(row => historyIdPattern.test(row.id)).map(toEntry)
        return { entries, usage: { ...db.prepare(usageSql).get(), maxEntries, maxBytes } }
      })
    },

    save({ id, createdAt, report, reportBytes, geojson }) {
      validId(id)
      const sources = JSON.stringify(report.evidence.sources.map(({ filename, sha256 }) => ({ filename, sha256 })))
      const filenames = normalize(report.evidence.sources.map(item => item.filename).join('\n'))
      const ips = normalize(searchIps(report, geojson))
      const geography = JSON.stringify(geojson)
      const geographyBytes = Buffer.byteLength(geography)
      if (geographyBytes > MAX_RESULT_RESPONSE_BYTES) {
        throw new HistoryError(422, 'The investigation geography exceeds the dashboard size limit.')
      }
      const payloadBytes = reportBytes.length + geographyBytes + Buffer.byteLength(sources + filenames + ips)
      return use(db => {
        db.exec('BEGIN IMMEDIATE')
        try {
          const existing = db.prepare('SELECT 1 FROM investigations WHERE id = ?').get(id)
          if (existing) {
            db.exec('COMMIT')
            return false
          }
          const usage = db.prepare(usageSql).get()
          if (usage.entries >= maxEntries || usage.bytes + payloadBytes > maxBytes) {
            throw new HistoryError(507, 'Local history is full. Delete a saved investigation to free space.')
          }
          db.prepare(`
            INSERT INTO investigations
              (id, created_at, saved_at, generated_at, sources, filenames_search, ips_search,
               report, report_sha256, geojson, geojson_sha256, records, alerts, payload_bytes)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          `).run(id, createdAt, new Date().toISOString(), report.generated_at_utc, sources, filenames, ips,
            reportBytes, reportDigest(reportBytes), geography, reportDigest(geography),
            report.correlation ? report.evidence.total_imported_records :
              report.traffic.total_records + (report.dns?.total_records ?? 0) + (report.http?.total_records ?? 0) + (report.tls?.total_records ?? 0) + (report.certificates?.total_records ?? 0),
            report.correlation ? report.correlation.finding_count :
              report.port_scan_alerts.length + (report.dns?.findings.length ?? 0) + (report.http?.findings.length ?? 0) + (report.tls?.findings.length ?? 0), payloadBytes)
          db.exec('COMMIT')
          return true
        } catch (error) {
          try { db.exec('ROLLBACK') } catch { /* transaction already rolled back */ }
          throw error
        }
      })
    },

    read(id) {
      validId(id)
      return use(db => {
        const row = db.prepare(`
          SELECT CASE WHEN length(report) <= ? THEN report END AS report,
                 report_sha256,
                 CASE WHEN length(CAST(geojson AS BLOB)) <= ? THEN geojson END AS geojson,
                 geojson_sha256
          FROM investigations WHERE id = ?
        `).get(MAX_REPORT_BYTES, MAX_RESULT_RESPONSE_BYTES, id)
        if (!row) throw new HistoryError(404, 'This saved investigation is unavailable.')
        try {
          if (!row.report || row.geojson === null) throw new Error('Archive payload exceeds read limits')
          const reportBytes = Buffer.from(row.report.buffer, row.report.byteOffset, row.report.byteLength)
          if (reportDigest(reportBytes) !== row.report_sha256 || reportDigest(row.geojson) !== row.geojson_sha256) {
            throw new Error('Archive digest mismatch')
          }
          return { reportBytes, report: JSON.parse(reportBytes.toString('utf8')), geojson: JSON.parse(row.geojson) }
        } catch {
          throw new HistoryError(422, 'The saved report is corrupt. Restore it from a trusted backup or delete this history entry.')
        }
      })
    },

    remove(id) {
      validId(id)
      return use(db => {
        if (!db.prepare('DELETE FROM investigations WHERE id = ?').run(id).changes) {
          throw new HistoryError(404, 'This saved investigation is unavailable.')
        }
      })
    },

    close() {
      database?.close()
      database = undefined
    },
  }
}
