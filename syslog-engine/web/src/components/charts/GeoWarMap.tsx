import { useMemo, useState } from 'react';
import { feature } from 'topojson-client';
import type { Topology, GeometryCollection } from 'topojson-specification';
import worldAtlas from 'world-atlas/countries-110m.json';
import { formatCompactBytes, type GeoArc, type GeoCountryAgg, type GeoPoint } from '@/api';
import { Badge } from '@/components/ui/badge';
import { Table, TableCell, TableHead, TableHeaderCell, TableRow, TableWrap } from '@/components/ui/table';

interface GeoWarMapProps {
  arcs: GeoArc[];
  topSources: GeoCountryAgg[];
  topDests: GeoCountryAgg[];
  home?: GeoPoint;
  selectedCountry: string;
  onSelectCountry: (code: string) => void;
}

interface CountryShape {
  id: string;
  iso2: string;
  name: string;
  d: string;
}

const MAP_W = 1000;
const MAP_H = 470;
const LAT_MAX = 82;
const LAT_MIN = -58;

function project(lon: number, lat: number): [number, number] {
  const clampedLat = Math.max(LAT_MIN, Math.min(LAT_MAX, lat));
  const x = ((lon + 180) / 360) * MAP_W;
  const y = ((LAT_MAX - clampedLat) / (LAT_MAX - LAT_MIN)) * MAP_H;
  return [x, y];
}

function ringToPath(ring: number[][]): string {
  if (!ring.length) return '';
  let d = '';
  for (let i = 0; i < ring.length; i++) {
    const [lon, lat] = ring[i];
    const [x, y] = project(lon, lat);
    if (i === 0 || Math.abs(lon - ring[i - 1][0]) > 180) {
      d += `M${x.toFixed(1)},${y.toFixed(1)}`;
    } else {
      d += `L${x.toFixed(1)},${y.toFixed(1)}`;
    }
  }
  return d + 'Z';
}

function geomToPath(geom: { type: string; coordinates: unknown }): string {
  if (geom.type === 'Polygon') {
    const rings = geom.coordinates as number[][][];
    return rings.map(ringToPath).join('');
  }
  if (geom.type === 'MultiPolygon') {
    const polys = geom.coordinates as number[][][][];
    return polys.map((rings) => rings.map(ringToPath).join('')).join('');
  }
  return '';
}

function arcCurvePath(src: [number, number], dst: [number, number]): { d: string; mid: [number, number] } {
  const [x1, y1] = src;
  const [x2, y2] = dst;
  const dx = x2 - x1;
  const dy = y2 - y1;
  const dist = Math.hypot(dx, dy);
  if (dist < 4) {
    // Local / same-city loop arc so domestic traffic stays visible
    const r = 18;
    return {
      d: `M${x1.toFixed(1)},${y1.toFixed(1)} C${(x1 - r).toFixed(1)},${(y1 - r * 1.4).toFixed(1)} ${(x1 + r).toFixed(1)},${(y1 - r * 1.4).toFixed(1)} ${x2.toFixed(1)},${y2.toFixed(1)}`,
      mid: [x1, y1 - r]
    };
  }
  const lift = Math.min(135, Math.max(26, dist * 0.28));
  const cx = (x1 + x2) / 2;
  const cy = Math.max(12, (y1 + y2) / 2 - lift);
  return {
    d: `M${x1.toFixed(1)},${y1.toFixed(1)} Q${cx.toFixed(1)},${cy.toFixed(1)} ${x2.toFixed(1)},${y2.toFixed(1)}`,
    mid: [0.25 * x1 + 0.5 * cx + 0.25 * x2, 0.25 * y1 + 0.5 * cy + 0.25 * y2]
  };
}

// ISO-3166-1 numeric -> ISO-2 mapping for interactive country highlighting/click filtering
const NUM_TO_ISO2: Record<string, string> = {
  '004': 'AF', '008': 'AL', '012': 'DZ', '024': 'AO', '032': 'AR', '036': 'AU', '040': 'AT', '031': 'AZ',
  '050': 'BD', '056': 'BE', '100': 'BG', '112': 'BY', '068': 'BO', '076': 'BR', '096': 'BN', '104': 'MM',
  '116': 'KH', '120': 'CM', '124': 'CA', '144': 'LK', '152': 'CL', '156': 'CN', '158': 'TW', '170': 'CO',
  '180': 'CD', '188': 'CR', '191': 'HR', '192': 'CU', '196': 'CY', '203': 'CZ', '208': 'DK', '214': 'DO',
  '218': 'EC', '818': 'EG', '233': 'EE', '231': 'ET', '246': 'FI', '250': 'FR', '268': 'GE', '276': 'DE',
  '288': 'GH', '300': 'GR', '320': 'GT', '344': 'HK', '348': 'HU', '352': 'IS', '356': 'IN', '360': 'ID',
  '364': 'IR', '368': 'IQ', '372': 'IE', '376': 'IL', '380': 'IT', '388': 'JM', '392': 'JP', '400': 'JO',
  '398': 'KZ', '404': 'KE', '408': 'KP', '410': 'KR', '414': 'KW', '418': 'LA', '428': 'LV', '422': 'LB',
  '434': 'LY', '440': 'LT', '442': 'LU', '458': 'MY', '484': 'MX', '498': 'MD', '496': 'MN', '504': 'MA',
  '508': 'MZ', '516': 'NA', '524': 'NP', '528': 'NL', '554': 'NZ', '566': 'NG', '578': 'NO', '512': 'OM',
  '586': 'PK', '591': 'PA', '598': 'PG', '600': 'PY', '604': 'PE', '608': 'PH', '616': 'PL', '620': 'PT',
  '634': 'QA', '642': 'RO', '643': 'RU', '682': 'SA', '686': 'SN', '688': 'RS', '702': 'SG', '703': 'SK',
  '705': 'SI', '710': 'ZA', '724': 'ES', '729': 'SD', '752': 'SE', '756': 'CH', '760': 'SY', '834': 'TZ',
  '764': 'TH', '788': 'TN', '792': 'TR', '800': 'UG', '804': 'UA', '784': 'AE', '826': 'GB', '840': 'US',
  '858': 'UY', '860': 'UZ', '862': 'VE', '704': 'VN', '887': 'YE', '894': 'ZM', '716': 'ZW'
};

export function GeoWarMap({
  arcs,
  topSources,
  topDests,
  home,
  selectedCountry,
  onSelectCountry
}: GeoWarMapProps) {
  const [view, setView] = useState<'map' | 'table'>('map');
  const [hoveredArc, setHoveredArc] = useState<GeoArc | null>(null);
  const [hoveredCountry, setHoveredCountry] = useState<{ code: string; name: string } | null>(null);

  const shapes = useMemo<CountryShape[]>(() => {
    const topo = worldAtlas as unknown as Topology<{ countries: GeometryCollection<{ name: string }> }>;
    const fc = feature(topo, topo.objects.countries);
    return fc.features
      .filter((f) => String(f.id) !== '010') // drop Antarctica to maximize tactical map real estate
      .map((f) => {
        const id = String(f.id ?? '').padStart(3, '0');
        return {
          id,
          iso2: NUM_TO_ISO2[id] || '',
          name: f.properties?.name || id,
          d: geomToPath(f.geometry as unknown as { type: string; coordinates: unknown })
        };
      });
  }, []);

  const countryActivity = useMemo(() => {
    const map = new Map<string, { total: number; threats: number }>();
    for (const c of [...topSources, ...topDests]) {
      const prev = map.get(c.code) || { total: 0, threats: 0 };
      prev.total += c.count;
      prev.threats += c.threats;
      map.set(c.code, prev);
    }
    return map;
  }, [topSources, topDests]);

  const homeXY = useMemo(() => {
    if (!home) return null;
    return project(home.lon, home.lat);
  }, [home]);

  // Unique destination nodes for radar impact rings
  const targets = useMemo(() => {
    const seen = new Map<string, { x: number; y: number; code: string; label: string; threat: boolean; count: number }>();
    for (const a of arcs) {
      if (a.dst.lat === 0 && a.dst.lon === 0) continue;
      const [x, y] = project(a.dst.lon, a.dst.lat);
      const key = `${a.dst.countryCode}:${Math.round(x / 6)}:${Math.round(y / 6)}`;
      const cur = seen.get(key);
      if (!cur) {
        seen.set(key, {
          x,
          y,
          code: a.dst.countryCode,
          label: `${a.dst.countryCode}${a.dst.city ? ` · ${a.dst.city}` : ''}`,
          threat: a.threat,
          count: a.count
        });
      } else {
        cur.count += a.count;
        if (a.threat) cur.threat = true;
      }
    }
    return Array.from(seen.values());
  }, [arcs]);

  // Unique source origins
  const origins = useMemo(() => {
    const seen = new Map<string, { x: number; y: number; code: string; name: string; threat: boolean; count: number }>();
    for (const a of arcs) {
      if (a.src.lat === 0 && a.src.lon === 0) continue;
      const [x, y] = project(a.src.lon, a.src.lat);
      const key = `${a.src.countryCode}:${Math.round(x / 6)}:${Math.round(y / 6)}`;
      const cur = seen.get(key);
      if (!cur) {
        seen.set(key, {
          x,
          y,
          code: a.src.countryCode,
          name: a.src.countryName,
          threat: a.threat,
          count: a.count
        });
      } else {
        cur.count += a.count;
        if (a.threat) cur.threat = true;
      }
    }
    return Array.from(seen.values());
  }, [arcs]);

  return (
    <div className="space-y-3">
      {/* Legend & View Toggle */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex flex-wrap items-center gap-3 text-[#9E9A8E]">
          <span className="inline-flex items-center gap-1.5 font-semibold text-[#F4F1EA]">
            <span className="h-2.5 w-5 rounded-full bg-[#FF4785]" />
            Attack / Threat Arc
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-0.5 w-5 border-t-2 border-dashed border-[#16AEC7]" />
            NetFlow Traffic
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-0.5 w-5 border-t-2 border-dotted border-[#64A620]" />
            Syslog DNS
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full border-2 border-[#C8FF2E] bg-[#9B72F2]" />
            Home Node ({home?.countryCode || 'ID'})
          </span>
        </div>

        <div className="flex items-center gap-2">
          {selectedCountry && (
            <button
              type="button"
              onClick={() => onSelectCountry('')}
              className="rounded-[4px] border-2 border-[#FF2E88] bg-[#2B121C] px-2 py-0.5 text-[11px] font-extrabold text-[#FFD0E0]"
            >
              Country: {selectedCountry} ×
            </button>
          )}
          <button
            type="button"
            onClick={() => setView(view === 'map' ? 'table' : 'map')}
            className="rounded-[4px] border-2 border-[#2D303C] bg-[#0B0B0D] px-2.5 py-1 text-[11px] font-bold uppercase text-[#C8FF2E] hover:border-[#C8FF2E]"
          >
            {view === 'map' ? 'Trajectories Table' : 'War Map View'}
          </button>
        </div>
      </div>

      {view === 'table' ? (
        <TableWrap className="max-h-[440px]">
          <Table>
            <TableHead>
              <tr>
                <TableHeaderCell>Engine</TableHeaderCell>
                <TableHeaderCell>Source IP &amp; Country</TableHeaderCell>
                <TableHeaderCell>Destination IP &amp; Country</TableHeaderCell>
                <TableHeaderCell>Category / Proto</TableHeaderCell>
                <TableHeaderCell>Hits / Pkts</TableHeaderCell>
                <TableHeaderCell>Volume</TableHeaderCell>
              </tr>
            </TableHead>
            <tbody>
              {arcs.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className="py-6 text-center text-[#9E9A8E]">
                    No active trajectories in current filter window.
                  </TableCell>
                </TableRow>
              ) : (
                arcs.map((a) => (
                  <TableRow key={a.id}>
                    <TableCell>
                      <Badge variant={a.threat ? 'magenta' : a.engine === 'netflow' ? 'cyan' : 'lime'}>
                        {a.engine}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <div className="font-mono-tech font-bold text-[#F4F1EA]">{a.srcIP}</div>
                      <div className="text-[11px] text-[#9E9A8E]">
                        {a.src.countryCode} · {a.src.countryName}
                        {a.src.city ? ` (${a.src.city})` : ''}
                        {a.src.asn ? ` · AS${a.src.asn}` : ''}
                      </div>
                    </TableCell>
                    <TableCell>
                      <div className="font-mono-tech font-bold text-[#F4F1EA]">{a.dstIP}</div>
                      <div className="text-[11px] text-[#9E9A8E]">
                        {a.dst.countryCode} · {a.dst.countryName}
                        {a.dst.city ? ` (${a.dst.city})` : ''}
                      </div>
                    </TableCell>
                    <TableCell>
                      <Badge variant={a.threat ? 'magenta' : 'default'}>{a.category}</Badge>
                    </TableCell>
                    <TableCell className="font-mono-tech">
                      {a.packets > 0 ? `${a.packets.toLocaleString()} pkt` : `${a.count.toLocaleString()} ev`}
                    </TableCell>
                    <TableCell className="font-mono-tech text-[#9E9A8E]">
                      {a.bytes > 0 ? formatCompactBytes(a.bytes) : '-'}
                    </TableCell>
                  </TableRow>
                ))
              )}
            </tbody>
          </Table>
        </TableWrap>
      ) : (
        <div className="relative overflow-hidden rounded-[6px] border-2 border-[#2D303C] bg-[#07080B]">
          {/* Subtle radar scanline background */}
          <svg
            viewBox={`0 0 ${MAP_W} ${MAP_H}`}
            className="block h-auto w-full select-none"
            role="img"
            aria-label="Global Source to Destination Cyber War Map"
          >
            <defs>
              <radialGradient id="warBgGlow" cx="50%" cy="50%" r="65%">
                <stop offset="0%" stopColor="#141824" />
                <stop offset="100%" stopColor="#07080B" />
              </radialGradient>
              <filter id="neonGlow" x="-30%" y="-30%" width="160%" height="160%">
                <feGaussianBlur stdDeviation="2.6" result="blur" />
                <feMerge>
                  <feMergeNode in="blur" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>
              <marker id="arrowThreat" viewBox="0 0 10 10" refX="7" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
                <path d="M 0 1 L 10 5 L 0 9 z" fill="#FF4785" />
              </marker>
              <marker id="arrowNetflow" viewBox="0 0 10 10" refX="7" refY="5" markerWidth="4.5" markerHeight="4.5" orient="auto-start-reverse">
                <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="#16AEC7" />
              </marker>
              <marker id="arrowSyslog" viewBox="0 0 10 10" refX="7" refY="5" markerWidth="4.5" markerHeight="4.5" orient="auto-start-reverse">
                <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="#64A620" />
              </marker>
            </defs>

            <rect width={MAP_W} height={MAP_H} fill="url(#warBgGlow)" />

            {/* Tactical Lat/Lon Graticule */}
            {[-120, -60, 0, 60, 120].map((lon) => {
              const [x] = project(lon, 0);
              return <line key={`lon-${lon}`} x1={x} y1={0} x2={x} y2={MAP_H} stroke="#1B1F2C" strokeWidth="0.7" strokeDasharray="3 5" />;
            })}
            {[-30, 0, 30, 60].map((lat) => {
              const [, y] = project(0, lat);
              return <line key={`lat-${lat}`} x1={0} y1={y} x2={MAP_W} y2={y} stroke="#1B1F2C" strokeWidth="0.7" strokeDasharray="3 5" />;
            })}

            {/* World Continents / Countries */}
            <g>
              {shapes.map((c) => {
                const act = c.iso2 ? countryActivity.get(c.iso2) : undefined;
                const isSelected = !!selectedCountry && c.iso2 === selectedCountry;
                const fill = isSelected
                  ? 'rgba(200, 255, 46, 0.34)'
                  : act?.threats
                    ? 'rgba(255, 71, 133, 0.26)'
                    : act?.total
                      ? 'rgba(22, 174, 199, 0.22)'
                      : '#171A23';
                const stroke = isSelected
                  ? '#C8FF2E'
                  : act?.threats
                    ? '#FF4785'
                    : act?.total
                      ? '#16AEC7'
                      : '#2A2F3E';

                return (
                  <path
                    key={c.id}
                    d={c.d}
                    fill={fill}
                    stroke={stroke}
                    strokeWidth={isSelected ? 1.4 : act ? 0.9 : 0.6}
                    className={c.iso2 ? 'cursor-pointer transition-colors hover:fill-[#2B3245]' : undefined}
                    onMouseEnter={() => c.iso2 && setHoveredCountry({ code: c.iso2, name: c.name })}
                    onMouseLeave={() => setHoveredCountry(null)}
                    onClick={() => c.iso2 && onSelectCountry(c.iso2 === selectedCountry ? '' : c.iso2)}
                  />
                );
              })}
            </g>

            {/* Curved Source -> Destination Trajectory Arcs */}
            <g>
              {arcs.map((a) => {
                if ((a.src.lat === 0 && a.src.lon === 0) || (a.dst.lat === 0 && a.dst.lon === 0)) return null;
                const p1 = project(a.src.lon, a.src.lat);
                const p2 = project(a.dst.lon, a.dst.lat);
                const { d } = arcCurvePath(p1, p2);
                const color = a.threat ? '#FF4785' : a.engine === 'netflow' ? '#16AEC7' : '#64A620';
                const marker = a.threat ? 'url(#arrowThreat)' : a.engine === 'netflow' ? 'url(#arrowNetflow)' : 'url(#arrowSyslog)';
                const isHovered = hoveredArc?.id === a.id;
                const width = isHovered ? 3.2 : a.threat ? 2.2 : 1.5;

                return (
                  <g
                    key={a.id}
                    className="cursor-pointer"
                    onMouseEnter={() => setHoveredArc(a)}
                    onMouseLeave={() => setHoveredArc(null)}
                    onClick={() => onSelectCountry(a.src.countryCode)}
                  >
                    {/* Wide invisible hit target for easy hover */}
                    <path d={d} fill="none" stroke="transparent" strokeWidth={12} />
                    {/* Static translucent rail */}
                    <path
                      d={d}
                      fill="none"
                      stroke={color}
                      strokeOpacity={isHovered ? 0.9 : a.threat ? 0.38 : 0.25}
                      strokeWidth={width}
                      strokeDasharray={a.engine === 'syslog' && !a.threat ? '3 4' : undefined}
                      markerEnd={marker}
                    />
                    {/* Animated missile / tracer overlay */}
                    <path
                      d={d}
                      fill="none"
                      stroke={color}
                      strokeOpacity={isHovered ? 1 : 0.92}
                      strokeWidth={width}
                      filter={a.threat || isHovered ? 'url(#neonGlow)' : undefined}
                      className={a.threat ? 'war-arc-threat' : 'war-arc-animated'}
                    />
                  </g>
                );
              })}
            </g>

            {/* Source Origin Nodes */}
            <g>
              {origins.map((o, idx) => (
                <g key={`orig-${idx}`}>
                  <circle
                    cx={o.x}
                    cy={o.y}
                    r={o.threat ? 4.2 : 3.2}
                    fill={o.threat ? '#FF4785' : '#16AEC7'}
                    stroke="#0B0B0D"
                    strokeWidth="1.2"
                  />
                  <text
                    x={o.x + 6}
                    y={o.y - 4}
                    fill="#F4F1EA"
                    fontSize="9"
                    fontWeight="800"
                    className="font-mono-tech pointer-events-none"
                  >
                    {o.code}
                  </text>
                </g>
              ))}
            </g>

            {/* Destination Target Impact Rings */}
            <g>
              {targets.map((t, idx) => (
                <g key={`tgt-${idx}`}>
                  <circle
                    cx={t.x}
                    cy={t.y}
                    r={t.threat ? 7 : 5}
                    fill="none"
                    stroke={t.threat ? '#FF4785' : '#C8FF2E'}
                    strokeWidth="1.6"
                    className="war-ring-pulse"
                  />
                  <circle
                    cx={t.x}
                    cy={t.y}
                    r={t.threat ? 4.5 : 3.5}
                    fill={t.threat ? '#FF2E88' : '#C8FF2E'}
                    stroke="#0B0B0D"
                    strokeWidth="1.2"
                  />
                </g>
              ))}
            </g>

            {/* Home ISP / Local Node Anchor */}
            {homeXY && (
              <g>
                <circle cx={homeXY[0]} cy={homeXY[1]} r={6} fill="#9B72F2" stroke="#C8FF2E" strokeWidth="2" />
                <text
                  x={homeXY[0] + 9}
                  y={homeXY[1] + 4}
                  fill="#C8FF2E"
                  fontSize="10"
                  fontWeight="900"
                  className="font-mono-tech pointer-events-none"
                >
                  HOME · {home?.countryCode || 'ID'}
                </text>
              </g>
            )}
          </svg>

          {/* Empty state overlay */}
          {arcs.length === 0 && (
            <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
              <div className="rounded-[6px] border-2 border-[#2D303C] bg-[#111216]/95 px-5 py-3 text-center shadow-[4px_4px_0_#0B0B0D]">
                <div className="font-zine text-sm uppercase text-[#C8FF2E]">Radar Armed — Awaiting Live Flows</div>
                <div className="mt-1 text-xs text-[#9E9A8E]">
                  Send NetFlow UDP (:2055) or Syslog DNS UDP (:514) traffic to ignite live country-to-country trajectories.
                </div>
              </div>
            </div>
          )}

          {/* Hover Inspection HUD */}
          {(hoveredArc || hoveredCountry) && (
            <div className="pointer-events-none absolute bottom-3 left-3 max-w-md rounded-[6px] border-2 border-[#C8FF2E] bg-[#111216]/95 px-3 py-2 text-xs shadow-[4px_4px_0_#0B0B0D]">
              {hoveredArc ? (
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <Badge variant={hoveredArc.threat ? 'magenta' : hoveredArc.engine === 'netflow' ? 'cyan' : 'lime'}>
                      {hoveredArc.threat ? `THREAT · ${hoveredArc.category}` : `${hoveredArc.engine.toUpperCase()} · ${hoveredArc.category}`}
                    </Badge>
                    <span className="font-mono-tech text-[11px] text-[#9E9A8E]">
                      {hoveredArc.packets > 0 ? `${hoveredArc.packets.toLocaleString()} pkts` : `${hoveredArc.count} hits`}
                      {hoveredArc.bytes > 0 ? ` · ${formatCompactBytes(hoveredArc.bytes)}` : ''}
                    </span>
                  </div>
                  <div className="font-mono-tech text-[11px] font-bold text-[#F4F1EA]">
                    {hoveredArc.srcIP} ({hoveredArc.src.countryCode}
                    {hoveredArc.src.city ? ` · ${hoveredArc.src.city}` : ''}) → {hoveredArc.dstIP} ({hoveredArc.dst.countryCode}
                    {hoveredArc.dst.city ? ` · ${hoveredArc.dst.city}` : ''})
                  </div>
                  {(hoveredArc.src.org || hoveredArc.dst.org) && (
                    <div className="text-[11px] text-[#9E9A8E]">
                      {hoveredArc.src.asn ? `AS${hoveredArc.src.asn} ${hoveredArc.src.org}` : hoveredArc.src.countryName}
                      {' → '}
                      {hoveredArc.dst.asn ? `AS${hoveredArc.dst.asn} ${hoveredArc.dst.org}` : hoveredArc.dst.countryName}
                    </div>
                  )}
                </div>
              ) : hoveredCountry ? (
                <div className="font-mono-tech text-[11px] text-[#F4F1EA]">
                  <span className="font-bold text-[#C8FF2E]">{hoveredCountry.code}</span> · {hoveredCountry.name}
                  <span className="ml-2 text-[#9E9A8E]">(click to filter)</span>
                </div>
              ) : null}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
