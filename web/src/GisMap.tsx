import { useEffect, useRef, useState } from 'react'
import * as maplibregl from 'maplibre-gl'
import type { StyleSpecification, Map as LibreMap } from 'maplibre-gl'
import workerUrl from 'maplibre-gl/dist/maplibre-gl-worker.mjs?url'
import { feature } from 'topojson-client'
import type { FeatureCollection, Geometry } from 'geojson'
import type { GeometryCollection, Topology } from 'topojson-specification'
import land from 'world-atlas/land-110m.json'
import 'maplibre-gl/dist/maplibre-gl.css'
import { loadGeography, type Geography, type Report } from './data'
import { bytes, number } from './format'
import { Empty } from './Overview'

const world = land as unknown as Topology<{ land: GeometryCollection }>
const landFeatures: FeatureCollection<Geometry> = feature(world, world.objects.land)
maplibregl.setWorkerUrl(workerUrl)

function LocalMap({ data }: { data: Geography }) {
  const host = useRef<HTMLDivElement>(null)
  const mapRef = useRef<LibreMap>(null)
  const [ready, setReady] = useState(false)
  const [mapError, setMapError] = useState('')
  const [showLines, setShowLines] = useState(true)
  const [activeIp, setActiveIp] = useState('')

  useEffect(() => {
    if (!host.current) return
    const style: StyleSpecification = {
      version: 8,
      sources: {
        land: { type: 'geojson', data: landFeatures, attribution: 'Natural Earth' },
        locations: { type: 'geojson', data: data.points },
        communications: { type: 'geojson', data: data.lines },
      },
      layers: [
        { id: 'ocean', type: 'background', paint: { 'background-color': '#14182a' } },
        { id: 'land', type: 'fill', source: 'land', paint: { 'fill-color': '#25243a' } },
        { id: 'shore', type: 'line', source: 'land', paint: { 'line-color': '#45405e', 'line-width': 1 } },
        { id: 'communications', type: 'line', source: 'communications',
          paint: { 'line-color': '#aa90ff', 'line-width': 2.5, 'line-opacity': 0.8 } },
        { id: 'locations', type: 'circle', source: 'locations',
          paint: { 'circle-radius': 7, 'circle-color': '#76e3c8', 'circle-stroke-color': '#19233c', 'circle-stroke-width': 2 } },
      ],
    }
    let map: LibreMap
    try {
      map = new maplibregl.Map({
        container: host.current, style, center: [0, 20], zoom: 1,
        maxZoom: 13, renderWorldCopies: false, dragRotate: false,
      })
    } catch {
      setMapError('WebGL is unavailable. The locations and communication lines are listed below.')
      return
    }
    mapRef.current = map
    map.addControl(new maplibregl.NavigationControl({ showCompass: false }), 'top-right')
    map.addControl(new maplibregl.ScaleControl({ unit: 'metric' }), 'bottom-left')
    map.on('load', () => {
      const bounds = new maplibregl.LngLatBounds()
      for (const point of data.points.features) bounds.extend(point.geometry.coordinates)
      if (!bounds.isEmpty()) map.fitBounds(bounds, { padding: 54, maxZoom: 8, duration: 0 })
      setReady(true)
    })
    map.on('error', event => setMapError(`The local map could not be rendered. ${event.error.message}`))
    map.on('click', 'locations', event => {
      const ip = event.features?.[0]?.properties.ip
      if (typeof ip === 'string') setActiveIp(ip)
    })
    map.on('mouseenter', 'locations', () => { map.getCanvas().style.cursor = 'pointer' })
    map.on('mouseleave', 'locations', () => { map.getCanvas().style.cursor = '' })
    return () => { map.remove(); mapRef.current = null }
  }, [data])

  useEffect(() => {
    if (ready) mapRef.current?.setLayoutProperty('communications', 'visibility', showLines ? 'visible' : 'none')
  }, [ready, showLines])

  function inspectLocation(ip: string) {
    setActiveIp(ip)
    const point = data.points.features.find(item => item.properties.ip === ip)
    if (point && ready) mapRef.current?.easeTo({ center: point.geometry.coordinates, duration: 350 })
  }

  const shownLines = data.lines.features.filter(({ properties }) =>
    !activeIp || properties.sourceIP === activeIp || properties.destinationIP === activeIp)
  return <>
    <section className="panel visual-panel">
      <div className="panel-heading with-action"><div><h2>Geographic activity</h2><p>{number(data.points.features.length)} points · {number(data.lines.features.length)} communication lines</p></div>
        <label className="toggle"><input type="checkbox" checked={showLines} onChange={event => setShowLines(event.target.checked)} /> Communication lines</label>
      </div>
      <div className="canvas-wrap">
        <div ref={host} className="map-canvas" aria-label="Synthetic geographic map" />
        {mapError ? <div className="map-message" role="alert">{mapError}</div> : !ready && <div className="map-message" role="status">Rendering local map…</div>}
      </div>
      <div className="visual-legend"><span><i className="legend-dot mint" /> Located IP</span>{showLines && <span><i className="legend-line" /> Communication line</span>}</div>
    </section>
    <div className="visual-grid location-details">
      <section className="panel">
        <div className="panel-heading"><h2>Locations</h2><p>Select a point on the map or in the list.</p></div>
        <ul className="location-list">{data.points.features.map(({ properties }) => <li key={properties.ip}>
          <button aria-pressed={activeIp === properties.ip} onClick={() => inspectLocation(properties.ip)}>
            <strong>{[properties.city, properties.country].filter(Boolean).join(', ') || 'Unnamed location'}</strong><span className="mono">{properties.ip}</span>
          </button>
        </li>)}</ul>
      </section>
      <section className="panel">
        <div className="panel-heading"><h2>Communication lines</h2><p>{activeIp ? `Filtered to ${activeIp}` : 'All exported lines'}</p>
          {activeIp && <button className="button reset-filter" onClick={() => setActiveIp('')}>Clear filter</button>}</div>
        {shownLines.length ? <ul className="relationship-list map-list">{shownLines.map(({ properties }, index) => <li key={index}><strong className="mono">{properties.sourceIP} → {properties.destinationIP}</strong><span>{properties.protocol} · {bytes(properties.bytes)}</span></li>)}</ul>
            : <Empty title="No communication lines" detail="No exported lines match the selected location." />}
      </section>
    </div>
  </>
}

export default function GisMap({ report }: { report: Report }) {
  const [state, setState] = useState<{ data: Geography } | { error: string } | null>(null)
  const available = report.geography.status !== 'unknown' && report.geography.coordinates_are_synthetic
  useEffect(() => {
    if (!available) return
    const controller = new AbortController()
    loadGeography(report, controller.signal).then(data => setState({ data }), (error: unknown) => {
      if (!controller.signal.aborted) setState({ error: error instanceof Error ? error.message : 'Could not read local GeoJSON.' })
    })
    return () => controller.abort()
  }, [available, report])
  if (!available) return <section className="panel"><Empty title="Locations unknown" detail="This report has no matching synthetic geolocation data. Run the CLI demo to generate map files." /></section>

  return <>
    <div className="notice amber-notice"><strong>Synthetic coordinates</strong><p>These demo locations are illustrative. {number(report.geography.unmapped_records)} records have unmapped endpoints.</p></div>
    {!state ? <p className="panel status-panel" role="status">Loading local GeoJSON…</p>
      : 'error' in state ? <section className="panel status-panel" role="alert"><strong>Could not load local GeoJSON</strong><p>{state.error}</p></section>
      : !state.data.points.features.length ? <section className="panel"><Empty title="No mapped locations" detail="The GeoJSON exports contain no points to plot." /></section>
      : <LocalMap data={state.data} />}
  </>
}
