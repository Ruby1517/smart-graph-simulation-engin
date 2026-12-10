import { createHash } from 'node:crypto'
import { mkdir, open } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { MAX_CORRELATION_FILES } from '../investigation-limits.mjs'

export class CorrelationUploadError extends Error {
  constructor(status, message) { super(message); this.status = status }
}

export function safeFilename(filename) {
  return typeof filename === 'string' && filename.length > 0 && Buffer.byteLength(filename) <= 160 &&
    !/^[. ]|[\\/\u0000-\u001f\u007f]/.test(filename)
}

export function readSourceManifest(value, maximumFile, maximumTotal) {
  if (!value || value.length > 5500) throw new CorrelationUploadError(400, 'Supply a bounded source manifest.')
  let sources
  try { sources = JSON.parse(value) } catch { throw new CorrelationUploadError(400, 'Invalid source manifest JSON.') }
  if (!Array.isArray(sources) || sources.length < 2 || sources.length > MAX_CORRELATION_FILES) {
    throw new CorrelationUploadError(400, 'Choose two to nine evidence files.')
  }
  let size = 0
  const files = sources.map((source, index) => {
    const scope = /^[A-Za-z0-9_.-]{1,64}$/
    if (!source || !safeFilename(source.filename) || !['conn', 'dns', 'http', 'ssl', 'x509'].includes(source.format) ||
        typeof source.sensor !== 'string' || !scope.test(source.sensor) ||
        typeof source.capture !== 'string' || !scope.test(source.capture) ||
        !Number.isSafeInteger(source.size) || source.size < 1) {
      throw new CorrelationUploadError(400, 'Each source needs a filename, format, sensor, capture, and positive byte count.')
    }
    size += source.size
    if (source.size > maximumFile || size > maximumTotal) {
      throw new CorrelationUploadError(413, 'The evidence bundle exceeds its per-file or total byte limit.')
    }
    return { ...source, path: `input/${index}/${source.filename}` }
  })
  return { files, size }
}

// The body is the original file bytes in manifest order. Chunk boundaries can fall anywhere.
export async function receiveBundle(request, directory, sources) {
  const uploaded = []
  let file, hash, remaining
  async function start() {
    const source = sources[uploaded.length]
    const path = join(directory, source.path)
    await mkdir(dirname(path), { mode: 0o700 })
    file = await open(path, 'wx', 0o600)
    hash = createHash('sha256')
    remaining = source.size
  }

  try {
    for await (const chunk of request.iterator({ destroyOnReturn: false })) {
      let index = 0
      while (index < chunk.length) {
        if (!file) {
          if (uploaded.length === sources.length) {
            throw new CorrelationUploadError(413, 'Body exceeds the declared evidence sizes.')
          }
          await start()
        }
        const part = chunk.subarray(index, index + remaining)
        await file.writeFile(part)
        hash.update(part)
        remaining -= part.length
        index += part.length
        if (remaining === 0) {
          await file.close()
          file = undefined
          uploaded.push({ bytes: sources[uploaded.length].size, sha256: hash.digest('hex') })
        }
      }
    }
    if (uploaded.length !== sources.length) {
      throw new CorrelationUploadError(400, 'The uploaded bytes do not match the source manifest.')
    }
    return uploaded
  } finally {
    await file?.close()
  }
}
