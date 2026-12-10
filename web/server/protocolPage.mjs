export const pageSize = 20

export class ProtocolPageError extends Error {}

export function offset(value, total, protocol) {
  if (value === null) return 0
  if (!/^\d{1,10}$/.test(value) || Number(value) > total) {
    throw new ProtocolPageError(`Invalid ${protocol} page offset.`)
  }
  return Number(value)
}

export function add(counts, key) {
  counts.set(key, (counts.get(key) ?? 0) + 1)
}

export const display = value => value.length > 253 ? value.slice(0, 252) + '…' : value

export function mostCommon(counts) {
  return [...counts].sort(([a, n], [b, m]) => m - n || a.localeCompare(b)).slice(0, 12)
    .map(([name, records]) => ({ name: display(name), records }))
}
