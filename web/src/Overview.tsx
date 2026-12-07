import { Activity, Database, Layers3, Radio, ShieldAlert } from 'lucide-react'
import type { Report } from './data'
import type { InvestigationCounts } from './investigationApi'
import { bytes, number, timestamp } from './format'

const colors = ['#a38afa', '#57d8c1', '#64a9fd', '#efb879', '#c37aee', '#f17d9d']

export function Empty({ title, detail }: { title: string; detail: string }) {
  return <div className="empty"><Layers3 size={22} aria-hidden /><strong>{title}</strong><p>{detail}</p></div>
}

export function AlertTable({ alerts }: { alerts: Report['port_scan_alerts'] }) {
  if (!alerts.length) return <Empty title="No port-scan alerts" detail="The detector returned no alerts for this report." />
  return <div className="table-scroll"><table>
    <thead><tr><th>Source IP</th><th>Destination IP</th><th>Distinct ports</th><th>First seen</th><th>Last seen</th></tr></thead>
    <tbody>{alerts.map((item, index) => <tr key={index}>
      <td className="mono"><span className="alert-dot" />{item.source_ip}</td>
      <td className="mono">{item.destination_ip}</td>
      <td><span className="port-count">{number(item.distinct_ports)}</span></td>
      <td className="mono time">{item.first_seen_utc ? timestamp(item.first_seen_utc) : item.first_seen}
        {item.first_seen_utc && <small className="source-time">Source {item.first_seen}</small>}</td>
      <td className="mono time">{item.last_seen_utc ? timestamp(item.last_seen_utc) : item.last_seen}
        {item.last_seen_utc && <small className="source-time">Source {item.last_seen}</small>}</td>
    </tr>)}</tbody>
  </table></div>
}

function DestinationPorts({ ports, portCount }: { ports: Report['traffic']['destination_port_counts']; portCount: number }) {
  const shown = [...ports].sort((a, b) => b.records - a.records || a.port - b.port).slice(0, 8)
  if (!shown.length || !shown[0].records) {
    return <Empty title="No destination port activity" detail="This report has no recorded destination port traffic." />
  }
  const tick = Math.max(1, Math.ceil(shown[0].records / 4))
  const ceiling = tick * 4
  return <div className="chart-scroll">
    <div className="port-chart" aria-label="Records by destination port">
      <div className="axis">{[4, 3, 2, 1, 0].map(step => <span key={step}>{number(step * tick)}</span>)}</div>
      <div className="plot">
        <div className="grid-lines" aria-hidden>{[4, 3, 2, 1, 0].map(step => <span key={step} />)}</div>
        <div className="bars" style={{ gridTemplateColumns: `repeat(${shown.length}, minmax(0, 1fr))` }}>
          {shown.map(({ port, records }) => <div className="bar-column" key={port} aria-label={`Port ${port}, ${number(records)} records`}>
            <div className="bar" style={{ height: `${records / ceiling * 100}%` }}>
              <span className="bar-value">{number(records)}</span>
            </div>
            <span className="bar-label mono">{port}</span>
          </div>)}
        </div>
      </div>
    </div>
    <p className="chart-footer"><span className="legend-dot purple" />Records per destination port{portCount > shown.length && ` · Top ${shown.length}`}</p>
  </div>
}

function Protocols({ protocols, other }: { protocols: Report['traffic']['protocol_counts']; other: number }) {
  const values = Object.entries(protocols).sort((a, b) => b[1] - a[1])
  if (other > 0) values.push(['Other protocols', other])
  const total = values.reduce((sum, [, count]) => sum + count, 0)
  if (!total) return <Empty title="No protocol traffic" detail="The report contains no protocol counts." />
  let offset = 0
  const segments = values.map(([, count], i) => {
    const start = offset
    offset += count / total * 100
    return `${colors[i % colors.length]} ${start}% ${Math.min(100, offset)}%`
  })
  return <>
    <div className="donut" style={{ backgroundImage: `conic-gradient(${segments.join(', ')})` }}>
      <div className="donut-center"><strong>{number(total)}</strong><span>Records</span></div>
    </div>
    <div className="protocol-list">
      {values.map(([protocol, value], i) => <div key={i}>
        <span><i className="legend-dot" style={{ background: colors[i % colors.length] }} />{protocol}</span>
        <span className="protocol-value">{number(value)} <span>{(value / total * 100).toFixed(0)}%</span></span>
      </div>)}
    </div>
  </>
}

export function Overview({ report, counts }: { report: Report; counts?: InvestigationCounts }) {
  const { traffic, port_scan_alerts: alerts } = report
  const alertCount = counts?.alerts ?? alerts.length
  const cards = [
    { Icon: Activity, label: 'Traffic records', value: number(traffic.total_records), note: 'Records analyzed', tone: 'purple' },
    { Icon: Database, label: 'Total traffic', value: bytes(traffic.total_bytes), note: `${number(traffic.total_bytes)} bytes`, tone: 'blue' },
    { Icon: Radio, label: 'Source IPs', value: number(counts?.sourceIps ?? Object.keys(traffic.source_ip_counts).length), note: 'Distinct reporting sources', tone: 'mint' },
    { Icon: ShieldAlert, label: 'Port-scan alerts', value: number(alertCount), note: alertCount ? 'Findings to investigate' : 'No findings in this report', tone: 'amber' },
  ]
  return <>
    <div className="metrics">
      {cards.map(({ Icon, label, value, note, tone }) => <section className="panel metric" key={label}>
        <div className="metric-top"><span className={`tile ${tone}`}><Icon size={19} /></span><span>{label}</span></div>
        <strong>{value}</strong><small>{note}</small>
      </section>)}
    </div>
    <div className="overview-grid">
      <section className="panel chart-card">
        <div className="panel-heading"><h2>Destination ports</h2><p>Traffic volume by destination port</p></div>
        <DestinationPorts ports={traffic.destination_port_counts} portCount={counts?.destinationPorts ?? traffic.destination_port_counts.length} />
      </section>
      <section className="panel chart-card protocol-card">
        <div className="panel-heading"><h2>Protocol breakdown</h2><p>Share of analyzed records</p></div>
        <Protocols protocols={traffic.protocol_counts} other={counts && counts.protocols > Object.keys(traffic.protocol_counts).length
          ? traffic.total_records - Object.values(traffic.protocol_counts).reduce((sum, count) => sum + count, 0)
          : 0} />
      </section>
    </div>
    <section className="panel recent-alerts">
      <div className="panel-heading with-action"><div><h2>Port-scan findings</h2><p>Alerts reported by the detector</p></div>
        <a href="#alerts" className="button">View alerts</a></div>
      <AlertTable alerts={alerts.slice(0, 5)} />
    </section>
    <footer className="report-footer"><span>Generated {timestamp(report.generated_at_utc)}</span><span>Report schema v{report.schema_version}</span></footer>
  </>
}
