const integer = new Intl.NumberFormat('en-US')
export const number = (value: number) => integer.format(value)
export const timestamp = (value: string) => value.replace('T', ' ').replace(/Z$/, ' UTC')
export const filename = (path: string) => path.split(/[\\/]/).at(-1) || path

export function bytes(size: number) {
  if (size < 1024) return `${number(size)} B`
  const units = ['KiB', 'MiB', 'GiB', 'TiB', 'PiB']
  let unit = 0
  let scaled = size / 1024
  while (scaled >= 1024 && unit < units.length - 1) {
    scaled /= 1024
    unit++
  }
  return `${scaled.toFixed(scaled >= 100 ? 0 : 2)} ${units[unit]}`
}
