import { useState } from 'react'
import { Check, Clipboard, FileCheck2 } from 'lucide-react'
import type { Report } from './data'
import { bytes, filename, number, timestamp } from './format'
import { Empty } from './Overview'

function CopyHash({ hash }: { hash: string }) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle')
  return <div className="hash">
    <code>{hash}</code>
    <button className="button icon-button" aria-label="Copy SHA-256" title="Copy SHA-256" onClick={async () => {
      try { await navigator.clipboard.writeText(hash); setState('copied') }
      catch { setState('failed') }
    }}>{state === 'copied' ? <Check size={16} /> : <Clipboard size={16} />}</button>
    {state !== 'idle' && <span role="status" className="copy-status">{state === 'copied' ? 'Copied' : 'Select the hash to copy it manually.'}</span>}
  </div>
}

export function Reports({ report, download }: { report: Report; download?: string }) {
  const { evidence, traffic, analysis_settings: settings } = report
  return <>
    <section className="panel">
      <div className="panel-heading with-action">
        <div><h2>Analysis summary</h2><p>Generated {timestamp(report.generated_at_utc)}</p></div>
        {download && <a className="button" href={download} download>Download full JSON</a>}
      </div>
      <dl className="details-grid">
        <div><dt>Analyzed records</dt><dd>{number(traffic.total_records)}</dd></div>
        <div><dt>Imported evidence records</dt><dd>{number(evidence.total_imported_records)}</dd></div>
        <div><dt>Total traffic</dt><dd>{bytes(traffic.total_bytes)}</dd></div>
        <div><dt>Port threshold</dt><dd>{settings ? number(settings.port_threshold) : 'Unavailable'}</dd></div>
        <div><dt>Observation window</dt><dd>{settings ? `${number(settings.window_seconds)} s` : 'Unavailable'}</dd></div>
        <div><dt>Report schema</dt><dd>Version {report.schema_version}</dd></div>
        <div><dt>Detection timezone</dt><dd>{report.timestamp_policy?.detection_timezone ?? 'Unavailable'}</dd></div>
      </dl>
    </section>
    <section className="page-stack"><div className="section-label"><h2>Evidence sources</h2><span>{number(evidence.sources.length)} files</span></div>
      {evidence.sources.length === 0 && <div className="panel"><Empty title="No evidence sources" detail="This report does not list any evidence files." /></div>}
      {evidence.sources.map((source, index) => <article className="panel evidence-card" key={index}>
        <div className="evidence-heading"><span className="tile purple"><FileCheck2 size={20} /></span>
          <div><h3>{filename(source.filename)}</h3><p className="mono">{source.filename}</p></div></div>
        <span className="field-label">SHA-256</span><CopyHash hash={source.sha256} />
        <dl className="details-grid evidence-details">
          <div><dt>Imported records</dt><dd>{number(source.imported_records)}</dd></div>
          <div><dt>Snapshot ID</dt><dd className="mono">{source.snapshot?.id ?? 'Unavailable'}</dd></div>
          <div><dt>Snapshot size</dt><dd>{source.snapshot ? `${number(source.snapshot.size_bytes)} bytes` : 'Unavailable'}</dd></div>
          <div><dt>Capture started</dt><dd>{source.snapshot ? timestamp(source.snapshot.capture_started_at_utc) : 'Unavailable'}</dd></div>
          <div><dt>Capture finished</dt><dd>{source.snapshot ? timestamp(source.snapshot.capture_finished_at_utc) : 'Unavailable'}</dd></div>
        </dl>
        {source.integrity_warnings.length ? <ul className="notices">{source.integrity_warnings.map((warning, i) => <li key={i}>{warning.message}</li>)}</ul>
          : <p className="muted">No evidence integrity warnings in this report.</p>}
      </article>)}
    </section>
    <section className="panel">
      <div className="panel-heading"><h2>Data quality and limitations</h2></div>
      <ul className="notices">{[...report.data_quality_warnings, ...report.forensic_limitations].map((notice, i) => <li key={i}>{notice.message}</li>)}</ul>
    </section>
  </>
}
