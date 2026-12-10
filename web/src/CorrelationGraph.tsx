import { useEffect, useRef, useState } from 'react'
import cytoscape, { type Core } from 'cytoscape'
import type { CorrelationPage } from './investigationApi'

const colors: Record<string, string> = { observed: '#94a9c0', exact: '#36d8c8', inferred: '#f6cb77', ambiguous: '#d8a7ff' }

export default function CorrelationGraph({ graph }: { graph: NonNullable<CorrelationPage['graph']> }) {
  const canvas = useRef<HTMLDivElement>(null)
  const instance = useRef<Core>(null)
  const [selected, setSelected] = useState('')
  useEffect(() => {
    if (!canvas.current || !graph.nodes.length) return
    const cy = cytoscape({
      container: canvas.current,
      maxZoom: 1.8,
      elements: [
        ...graph.nodes.map(node => ({ data: { id: String(node.id), label: node.label, type: node.type,
          description: `${node.label} · ${node.type} · ${node.sensor} / ${node.capture}` } })),
        ...graph.edges.map((edge, index) => ({ data: { id: `edge-${index}`, source: String(edge.from), target: String(edge.to),
          color: colors[edge.confidence], confidence: edge.confidence, description: `${edge.type} · ${edge.confidence} · event ${edge.event + 1}` } })),
      ],
      layout: { name: 'cose', animate: false, randomize: true, padding: 35, nodeDimensionsIncludeLabels: true },
      style: [
        { selector: 'node', style: { label: 'data(label)', 'font-size': 10, color: '#ecf5ff', 'text-wrap': 'ellipsis',
          'text-max-width': '125px', 'text-valign': 'bottom', 'background-color': '#43819b', width: 18, height: 18 } },
        { selector: 'node[type = "host"]', style: { 'background-color': '#65b6f5', shape: 'round-rectangle' } },
        { selector: 'node[type = "domain"]', style: { 'background-color': '#8dbda2', shape: 'diamond' } },
        { selector: 'node[type = "x509_certificate"]', style: { 'background-color': '#8ed3dc', shape: 'hexagon' } },
        { selector: 'node[type = "finding"]', style: { 'background-color': '#e6aa6c', shape: 'triangle' } },
        { selector: 'edge', style: { 'curve-style': 'bezier', width: 2, 'line-color': 'data(color)',
          'target-arrow-shape': 'triangle', 'target-arrow-color': 'data(color)' } },
        { selector: 'edge[confidence = "inferred"], edge[confidence = "ambiguous"]', style: { 'line-style': 'dashed' } },
        { selector: ':selected', style: { 'overlay-opacity': .2 } },
      ],
    })
    instance.current = cy
    cy.on('tap', 'node, edge', event => setSelected(event.target.data('description')))
    return () => { cy.destroy(); instance.current = null }
  }, [graph])

  const nodes = new Map(graph.nodes.map(node => [node.id, node.label]))
  return <section className="panel">
    <div className="panel-heading with-action"><div><h2>Evidence graph</h2>
      <p>Solid lines show observed or exact links. Dashed lines show inferred or ambiguous links.</p></div>
      {graph.nodes.length > 0 && <button type="button" className="button" onClick={() => instance.current?.fit(undefined, 35)}>Fit graph</button>}</div>
    <div ref={canvas} className="graph-canvas" aria-label="Interactive evidence graph" role="img" hidden={!graph.nodes.length} />
    <p className="status-panel" role="status">{selected || (graph.nodes.length
      ? 'Select a node or an edge, or review the relationships below.'
      : 'No graph relationships match these filters.')}</p>
    {graph.edges.length > 0 && <div className="table-scroll"><table>
      <thead><tr><th>From</th><th>To</th><th>Relationship</th><th>Confidence</th><th>Event</th></tr></thead>
      <tbody>{graph.edges.map((edge, i) => <tr key={i}>
        <td>{nodes.get(edge.from)}</td><td>{nodes.get(edge.to)}</td><td>{edge.type}</td><td>{edge.confidence}</td><td>{edge.event + 1}</td>
      </tr>)}</tbody>
    </table></div>}
  </section>
}
