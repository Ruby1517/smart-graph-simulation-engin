import { useEffect, useMemo, useRef, useState } from 'react'
import cytoscape, { type Core, type ElementDefinition } from 'cytoscape'
import { Focus, Minus, Plus } from 'lucide-react'
import { relationships, type Report } from './data'
import { bytes, number } from './format'
import { Empty } from './Overview'

export default function NetworkGraph({ report, limited = false }: { report: Report; limited?: boolean }) {
  const host = useRef<HTMLDivElement>(null)
  const graph = useRef<Core>(null)
  const [selected, setSelected] = useState('')
  const [showAlerts, setShowAlerts] = useState(true)
  const { nodes, observed, alertOnly } = useMemo(() => relationships(report), [report])
  const edges = useMemo<ElementDefinition[]>(() => [
    ...observed.map((edge, index) => ({
      data: { id: `flow-${index}`, source: `ip-${edge.source_ip}`, target: `ip-${edge.destination_ip}` },
      classes: 'observed',
    })),
    ...alertOnly.map((edge, index) => ({
      data: { id: `alert-${index}`, source: `ip-${edge.source_ip}`, target: `ip-${edge.destination_ip}` },
      classes: 'alert-only',
    })),
  ], [alertOnly, observed])

  useEffect(() => {
    if (!host.current || !nodes.length) return
    const cy = cytoscape({
      container: host.current,
      elements: [
        ...nodes.map(address => ({ data: { id: `ip-${address}`, address } })),
        ...edges,
      ],
      layout: { name: nodes.length < 60 ? 'circle' : 'grid', padding: 58 },
      minZoom: 0.15,
      maxZoom: 4,
      autoungrabify: false,
      style: [
        { selector: 'node', style: {
          'background-color': '#443570', 'border-color': '#af99ff', 'border-width': 2,
          width: 29, height: 29, label: 'data(address)', color: '#eee8ff',
          'font-size': 13, 'font-family': 'monospace', 'text-valign': 'bottom', 'text-margin-y': 9,
          'text-background-color': '#191728', 'text-background-opacity': 0.9, 'text-background-padding': '4px',
        } },
        { selector: 'node:selected', style: { 'background-color': '#ad94fd', 'border-color': '#eadfff' } },
        { selector: 'edge', style: {
          width: 2, 'curve-style': 'bezier', 'line-color': '#9275f3',
          'target-arrow-shape': 'triangle', 'target-arrow-color': '#9275f3',
        } },
        { selector: '.alert-only', style: {
          'line-style': 'dashed', 'line-color': '#edb26e', 'target-arrow-color': '#edb26e',
        } },
      ],
    })
    graph.current = cy
    cy.on('tap', 'node', event => setSelected(event.target.data('address')))
    return () => { cy.destroy(); graph.current = null }
  }, [edges, nodes])

  useEffect(() => {
    const cy = graph.current
    if (!cy) return
    cy.edges('.alert-only').style('display', showAlerts ? 'element' : 'none')
  }, [edges, nodes, showAlerts])

  useEffect(() => {
    const cy = graph.current
    if (!cy) return
    cy.nodes().unselect()
    cy.getElementById(`ip-${selected}`).select()
  }, [edges, nodes, selected])

  function zoom(factor: number) {
    const cy = graph.current
    if (cy) cy.zoom({ level: cy.zoom() * factor, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } })
  }

  const shownAddress = nodes.includes(selected) ? selected : ''
  const selectedFlows = observed.filter(item => item.source_ip === shownAddress || item.destination_ip === shownAddress)
  const selectedAlerts = report.port_scan_alerts.filter(item => item.source_ip === shownAddress || item.destination_ip === shownAddress)

  return <>
    <div className="notice"><strong>Relationship coverage</strong><p>{limited
      ? 'This view uses up to 40 top source IPs and the first five reported alerts. The engine has no located traffic pairs for this evidence.'
      : 'The report lists traffic pairs only when both endpoints have locations. Other source IPs and alert endpoints may appear without observed traffic links.'}</p></div>
    {!nodes.length ? <section className="panel"><Empty title="No IPs to display" detail="This report contains no source IPs, located traffic pairs, or alert endpoints." /></section>
      : <div className="visual-grid">
        <section className="panel visual-panel">
          <div className="panel-heading with-action"><div><h2>IP relationships</h2><p>{number(nodes.length)} IPs · {number(observed.length)} observed pairs</p></div>
            <label className="toggle"><input type="checkbox" checked={showAlerts} onChange={event => setShowAlerts(event.target.checked)} /> Alert-only links</label>
          </div>
          <div className="canvas-wrap">
            <div ref={host} className="graph-canvas" role="img" aria-label="Interactive network graph. Select an IP in the details panel for a keyboard-accessible view." />
            <div className="canvas-controls">
              <button className="button icon-button" aria-label="Zoom in" title="Zoom in" onClick={() => zoom(1.25)}><Plus size={17} /></button>
              <button className="button icon-button" aria-label="Zoom out" title="Zoom out" onClick={() => zoom(0.8)}><Minus size={17} /></button>
              <button className="button icon-button" aria-label="Fit graph" title="Fit graph" onClick={() => graph.current?.fit(undefined, 55)}><Focus size={17} /></button>
            </div>
          </div>
          <div className="visual-legend"><span><i className="legend-line" /> Located traffic pair</span>{showAlerts && <span><i className="legend-line dashed" /> Alert-only relationship</span>}</div>
        </section>
        <section className="panel inspector">
          <div className="panel-heading"><h2>Inspect IP</h2><p>Select a node or choose an address.</p></div>
          <div className="inspector-content">
            <label className="field-label" htmlFor="inspect-ip">IP address</label>
            <select id="inspect-ip" value={shownAddress} onChange={event => setSelected(event.target.value)}>
              <option value="">Choose an IP</option>{nodes.map(ip => <option key={ip}>{ip}</option>)}
            </select>
            {shownAddress ? <>
              <dl className="compact-details"><div><dt>Records as source</dt><dd>{report.traffic.source_ip_counts[shownAddress] === undefined ? 'Unavailable' : number(report.traffic.source_ip_counts[shownAddress])}</dd></div><div><dt>Port-scan findings</dt><dd>{number(selectedAlerts.length)}</dd></div></dl>
              <ul className="relationship-list">{selectedFlows.map((edge, i) => <li key={i}><strong className="mono">{edge.source_ip} → {edge.destination_ip}</strong><span>{number(edge.records)} records · {bytes(edge.bytes)}</span></li>)}</ul>
              {!selectedFlows.length && <p className="muted">No located traffic pairs for this IP.</p>}
            </> : <p className="muted">Select an IP to see its reported connections and alert count.</p>}
          </div>
        </section>
      </div>}
  </>
}
