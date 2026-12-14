import { useCallback, useEffect, useState } from 'react';
import { Crosshair, Globe, Network, RefreshCw, Search, ShieldAlert } from 'lucide-react';
import { apiJson, formatCompactBytes, type GeoMapResponse, type GeoPoint } from '@/api';
import { GeoWarMap } from '@/components/charts/GeoWarMap';
import { RankedBarChart } from '@/components/charts/RankedBarChart';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Select } from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';

interface WarMapTabProps {
  refreshToken: number;
  onNotify: (msg: string, kind?: 'ok' | 'err') => void;
}

export function WarMapTab({ refreshToken, onNotify }: WarMapTabProps) {
  const [windowVal, setWindowVal] = useState('1h');
  const [sourceEngine, setSourceEngine] = useState('all');
  const [country, setCountry] = useState('');
  const [threatOnly, setThreatOnly] = useState(false);
  const [data, setData] = useState<GeoMapResponse | null>(null);
  const [lookupIP, setLookupIP] = useState('');
  const [lookupResult, setLookupResult] = useState<GeoPoint | null>(null);

  const load = useCallback(async () => {
    try {
      const sp = new URLSearchParams();
      sp.set('window', windowVal);
      sp.set('source', sourceEngine);
      sp.set('limit', '140');
      if (country) sp.set('country', country);
      if (threatOnly) sp.set('threatOnly', 'true');
      const res = await apiJson<GeoMapResponse>(`/api/v1/geomap?${sp.toString()}`);
      setData(res);
    } catch {
      onNotify('Failed to load GeoIP war map telemetry', 'err');
    }
  }, [country, onNotify, sourceEngine, threatOnly, windowVal]);

  useEffect(() => {
    void load();
    const id = window.setInterval(() => void load(), 4500);
    return () => window.clearInterval(id);
  }, [load, refreshToken]);

  async function runLookup(e: React.FormEvent) {
    e.preventDefault();
    const ip = lookupIP.trim();
    if (!ip) return;
    try {
      const gp = await apiJson<GeoPoint>(`/api/v1/geoip/${encodeURIComponent(ip)}`);
      setLookupResult(gp);
    } catch {
      onNotify(`GeoIP lookup failed for ${ip}`, 'err');
    }
  }

  const summary = data?.summary;

  // Aggregate the live arcs by originating ASN so operators can spot hostile networks.
  const asnRows = Object.values(
    (data?.arcs || []).reduce<Record<string, { key: string; count: number; packets: number; threats: number }>>((acc, arc) => {
      const key = arc.src.asn
        ? `AS${arc.src.asn} · ${arc.src.org || arc.src.countryCode || 'unknown'}`
        : `${arc.src.countryName || 'Unmapped'} (no ASN)`;
      const row = acc[key] || (acc[key] = { key, count: 0, packets: 0, threats: 0 });
      row.count += arc.count || 1;
      row.packets += arc.packets || 0;
      if (arc.threat) row.threats += arc.count || 1;
      return acc;
    }, {})
  ).sort((a, b) => (b.packets || b.count) - (a.packets || a.count));

  return (
    <div className="space-y-5">
      {/* KPI Row */}
      <section className="grid grid-cols-2 gap-3 lg:grid-cols-4" aria-label="War Map Key Metrics">
        <Card className="grunge-card-pink">
          <div className="text-[11px] font-bold uppercase text-[#9E9A8E]">Active Threat Arcs</div>
          <div className="mt-1 font-mono-tech text-2xl font-extrabold text-[#FF4785]">
            {(summary?.threatArcs ?? 0).toLocaleString()}
          </div>
          <div className="mt-1 text-[11px] text-[#9E9A8E]">
            of {(summary?.totalArcs ?? 0).toLocaleString()} live trajectories
          </div>
        </Card>

        <Card className="grunge-card-lime">
          <div className="text-[11px] font-bold uppercase text-[#9E9A8E]">Country Coverage</div>
          <div className="mt-1 font-mono-tech text-2xl font-extrabold text-[#C8FF2E]">
            {summary?.srcCountries ?? 0} → {summary?.dstCountries ?? 0}
          </div>
          <div className="mt-1 text-[11px] text-[#9E9A8E]">Unique Source → Destination countries</div>
        </Card>

        <Card>
          <div className="text-[11px] font-bold uppercase text-[#9E9A8E]">Mapped Volume</div>
          <div className="mt-1 font-mono-tech text-2xl font-extrabold text-[#16AEC7]">
            {(summary?.totalPackets || summary?.totalEvents || 0).toLocaleString()}
          </div>
          <div className="mt-1 font-mono-tech text-[11px] text-[#9E9A8E]">
            {summary?.totalBytes ? formatCompactBytes(summary.totalBytes) : `${(summary?.totalEvents ?? 0).toLocaleString()} events`}
          </div>
        </Card>

        <Card>
          <div className="text-[11px] font-bold uppercase text-[#9E9A8E]">Offline GeoIP DB</div>
          <div className="mt-1 flex items-center gap-2">
            <Badge variant={data?.geoip?.loaded ? 'lime' : 'danger'}>
              {data?.geoip?.loaded ? 'MaxMind Ready' : 'Centroid Fallback'}
            </Badge>
            {data?.geoip?.asnDb && <Badge variant="cyan">ASN</Badge>}
          </div>
          <div className="mt-1.5 text-[11px] text-[#9E9A8E]">
            Home: {data?.geoip?.home?.countryCode || 'ID'} · {data?.geoip?.home?.city || 'Jakarta'}
          </div>
        </Card>
      </section>

      {/* Main Cyber War Map Theater */}
      <Card className="grunge-card-lime">
        <CardHeader className="flex-wrap gap-3">
          <div className="flex items-center gap-2.5">
            <div className="grid h-8 w-8 place-items-center rounded-[5px] border-2 border-[#0B0B0D] bg-[#FF2E88] text-white">
              <Crosshair className="h-4 w-4" />
            </div>
            <div>
              <CardTitle>Live Cyber War Map — Source → Destination Country Matrix</CardTitle>
              <CardDescription>
                Real-time GeoIP trajectories combining NetFlow DDoS/Flows and Syslog DNS threats. Click any country or arc to isolate.
              </CardDescription>
            </div>
          </div>

          {/* Filter Toolbar */}
          <div className="flex flex-wrap items-center gap-2">
            <Select value={windowVal} onChange={(e) => setWindowVal(e.target.value)} aria-label="War map time window" className="w-24">
              <option value="15m">15m</option>
              <option value="1h">1h</option>
              <option value="6h">6h</option>
              <option value="24h">24h</option>
            </Select>

            <Select value={sourceEngine} onChange={(e) => setSourceEngine(e.target.value)} aria-label="Telemetry source" className="w-36">
              <option value="all">All Engines</option>
              <option value="netflow">NetFlow Only</option>
              <option value="syslog">Syslog DPI Only</option>
            </Select>

            <div className="flex items-center gap-2 rounded-[5px] border-2 border-[#2D303C] bg-[#0B0B0D] px-2.5 py-1.5">
              <label htmlFor="warThreatOnly" className="text-[11px] font-bold uppercase text-[#F4F1EA]">
                Threats Only
              </label>
              <Switch id="warThreatOnly" checked={threatOnly} onCheckedChange={setThreatOnly} />
            </div>

            <Button type="button" variant="outline" size="sm" onClick={() => void load()}>
              <RefreshCw className="h-3.5 w-3.5" /> Sync
            </Button>
          </div>
        </CardHeader>

        <GeoWarMap
          arcs={data?.arcs || []}
          topSources={data?.topSourceCountries || []}
          topDests={data?.topDestCountries || []}
          home={data?.geoip?.home}
          selectedCountry={country}
          onSelectCountry={setCountry}
        />
      </Card>

      {/* Corridors + Top Source / Dest Countries + IP Inspector */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-[#FF4785]" />
              <div>
                <CardTitle>Top Source → Dest Corridors</CardTitle>
                <CardDescription>Click a corridor to filter the war map.</CardDescription>
              </div>
            </div>
          </CardHeader>

          <div className="space-y-2">
            {(data?.topCorridors || []).length === 0 ? (
              <div className="rounded-[5px] border border-dashed border-[#2D303C] p-4 text-center text-xs text-[#9E9A8E]">
                No country corridors yet.
              </div>
            ) : (
              (data?.topCorridors || []).slice(0, 8).map((c) => (
                <button
                  key={c.key}
                  type="button"
                  onClick={() => setCountry(c.srcCode === country ? '' : c.srcCode)}
                  className="flex w-full items-center justify-between rounded-[5px] border-2 border-[#232632] bg-[#0B0B0D] px-3 py-2 text-left transition-colors hover:border-[#C8FF2E]"
                >
                  <div>
                    <div className="font-mono-tech text-xs font-extrabold text-[#F4F1EA]">
                      <span className="text-[#FF4785]">{c.srcCode}</span> → <span className="text-[#C8FF2E]">{c.dstCode}</span>
                    </div>
                    <div className="text-[11px] text-[#9E9A8E]">
                      {c.srcName} → {c.dstName}
                    </div>
                  </div>
                  <div className="text-right font-mono-tech text-xs">
                    {c.threats > 0 && <Badge variant="magenta" className="mb-0.5">{c.threats} threat</Badge>}
                    <div className="text-[11px] text-[#9E9A8E]">
                      {c.packets > 0 ? `${c.packets.toLocaleString()} pkt` : `${c.count} ev`}
                    </div>
                  </div>
                </button>
              ))
            )}
          </div>
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <Globe className="h-4 w-4 text-[#16AEC7]" />
              <div>
                <CardTitle>Top Source Countries</CardTitle>
                <CardDescription>Click a country bar to isolate.</CardDescription>
              </div>
            </div>
          </CardHeader>
          <RankedBarChart
            items={(data?.topSourceCountries || []).slice(0, 8).map((c) => ({
              label: `${c.code} · ${c.name}`,
              value: c.packets > 0 ? c.packets : c.count,
              subtitle: c.threats > 0 ? `${c.threats} threat` : undefined
            }))}
            onSelectItem={(label) => {
              const iso = label.split(' · ')[0];
              setCountry(iso === country ? '' : iso);
            }}
            activeLabel={country ? `${country} · ${(data?.topSourceCountries || []).find((c) => c.code === country)?.name || ''}` : undefined}
            emptyMessage="No source countries mapped yet."
          />
        </Card>

        <Card>
          <CardHeader>
            <div>
              <CardTitle>Top Targets &amp; GeoIP Inspector</CardTitle>
              <CardDescription>Destination countries + instant offline MaxMind lookup.</CardDescription>
            </div>
          </CardHeader>

          <form className="mb-4 flex gap-2" onSubmit={(e) => void runLookup(e)}>
            <Input
              value={lookupIP}
              onChange={(e) => setLookupIP(e.target.value)}
              placeholder="Lookup IP e.g. 8.8.8.8"
              aria-label="GeoIP lookup IP address"
            />
            <Button type="submit" variant="default" size="sm">
              <Search className="h-3.5 w-3.5" /> GeoIP
            </Button>
          </form>

          {lookupResult && (
            <div className="mb-4 rounded-[5px] border-2 border-[#16AEC7] bg-[#0B0B0D] p-3 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-mono-tech font-extrabold text-[#C8FF2E]">{lookupResult.ip}</span>
                <Badge variant="cyan">{lookupResult.countryCode}</Badge>
              </div>
              <div className="mt-1 text-[#F4F1EA]">
                {lookupResult.countryName}
                {lookupResult.city ? ` · ${lookupResult.city}` : ''}
              </div>
              <div className="mt-0.5 font-mono-tech text-[11px] text-[#9E9A8E]">
                {lookupResult.lat.toFixed(3)}, {lookupResult.lon.toFixed(3)}
                {lookupResult.asn ? ` · AS${lookupResult.asn} ${lookupResult.org || ''}` : ''}
              </div>
            </div>
          )}

          <RankedBarChart
            items={(data?.topDestCountries || []).slice(0, 6).map((c) => ({
              label: `${c.code} · ${c.name}`,
              value: c.packets > 0 ? c.packets : c.count,
              subtitle: c.threats > 0 ? `${c.threats} targeted` : undefined
            }))}
            onSelectItem={(label) => {
              const iso = label.split(' · ')[0];
              setCountry(iso === country ? '' : iso);
            }}
            activeLabel={country ? `${country} · ${(data?.topDestCountries || []).find((c) => c.code === country)?.name || ''}` : undefined}
            emptyMessage="No destination countries mapped yet."
          />
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <Network className="h-4 w-4 text-[#9B72F2]" />
              <div>
                <CardTitle>Top Source ASNs &amp; Orgs</CardTitle>
                <CardDescription>Live-arc volume by originating network (ASN).</CardDescription>
              </div>
            </div>
            <Badge variant="violet">{asnRows.length} origins</Badge>
          </CardHeader>
          <RankedBarChart
            items={asnRows.slice(0, 8).map((r) => ({
              label: r.key,
              value: r.packets > 0 ? r.packets : r.count,
              subtitle: r.threats > 0 ? `${r.threats.toLocaleString()} threat` : undefined
            }))}
            emptyMessage="No ASN telemetry in this window yet."
          />
        </Card>
      </div>
    </div>
  );
}
