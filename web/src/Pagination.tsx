export function Pagination({ label, start, count, total, onPage }: {
  label: string; start: number; count: number; total: number; onPage: (offset: number) => void
}) {
  if (total <= 20) return null
  return <div className="report-footer">
    <button className="button" disabled={start === 0} onClick={() => onPage(Math.max(0, start - 20))}>Previous {label}</button>
    <span>{start + 1}–{start + count} of {total}</span>
    <button className="button" disabled={start + count >= total} onClick={() => onPage(start + count)}>Next {label}</button>
  </div>
}
