import { useCallback, useEffect, useRef, useState } from 'react';
import { Activity, Flame, ShieldBan, Terminal, Zap } from 'lucide-react';
import { apiJson, formatCompactBytes, formatNetflowIP, type NetflowAttack, type NetflowFlow, type NetflowTalker } from '@/api';
import { RankedBarChart } from '@/components/charts/RankedBarChart';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Table, TableCell, TableHead, TableHeaderCell, TableRow, TableWrap } from '@/components/ui/table';

interface NetflowTabProps {
  onNotify: (msg: string, kind?: 'ok' | 'err') => void;
  onServiceDot: (svc: 'syslog' | 'netflow' | 'bgp' | 'logixy', state: 'ok' | 'warn' | 'err') => void;
}

type TalkerView = 'sources' | 'destinations' | 'ports';

interface PipelineDiag {
  collector?: { packets_received?: number; packets_dropped?: number; read_errors?: number; uptime_seconds?: number };
  collector_queue?: { queue_len?: number; queue_capacity?: number; queue_fill_pct?: number };
  parser?: {
    packets_received?: number;
    parse_errors?: number;
    flow_records_enqueued?: number;
    flow_records_dropped?: number;
    packets_v9_parsed?: number;
    packets_v10_parsed?: number;
  };
  parser_queue?: { queue_len?: number; queue_capacity?: number; queue_fill_pct?: number } | null;
  netflow_v5?: { packets_total?: number };
  netflow_v9?: { template_count?: number; template_misses?: number; packets_invalid?: number };
  ipfix?: { template_count?: number; template_misses?: number; packets_invalid?: number };
  analyzer?: {
    active_sources?: number;
    active_destinations?: number;
    protocol_breakdown?: Record<string, number>;
    recent_flows_stored?: number;
  };
  detector?: { active_attack_states?: number; buffered_attacks_in_mem?: number; detect_cycles?: number };
}

const FLOOD_VECTORS: Array<{ key: string; label: string }> = [
  { key: 'udp', label: 'UDP volume' },
  { key: 'tcp', label: 'TCP volume' },
  { key: 'icmp', label: 'ICMP flood' },
  { key: 'syn', label: 'SYN flood' },
  { key: 'ack', label: 'ACK flood' },
  { key: 'rst', label: 'RST flood' },
  { key: 'fin', label: 'FIN scan' },
  { key: 'dns', label: 'DNS amp' },
  { key: 'ntp', label: 'NTP amp' },
  { key: 'ssdp', label: 'SSDP amp' },
  { key: 'snmp', label: 'SNMP amp' },
  { key: 'memcached', label: 'Memcached amp' },
  { key: 'http', label: 'HTTP flood' },
  { key: 'small_pkt', label: 'Small packets' }
];

// Proxy errors arrive as a JSON body ({"error":"..."}); show the sentence, not the envelope.
function proxyDetail(raw: string): string {
  try {
    return (JSON.parse(raw) as { error?: string }).error || raw;
  } catch {
    return raw;
  }
}

export function NetflowTab({ onNotify, onServiceDot }: NetflowTabProps) {
  const [view, setView] = useState<TalkerView>('sources');
  const [totalSources, setTotalSources] = useState(0);
  const [talkers, setTalkers] = useState<NetflowTalker[]>([]);
  const [attacks, setAttacks] = useState<NetflowAttack[]>([]);
  const [flows, setFlows] = useState<NetflowFlow[]>([]);
  const [pipeline, setPipeline] = useState<PipelineDiag | null>(null);
  const [flowQuery, setFlowQuery] = useState('');
  const [blockIP, setBlockIP] = useState('');
  const [scriptText, setScriptText] = useState('');
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  const load = useCallback(async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    try {
      const topEndpoint =
        view === 'sources'
          ? '/api/netflow/top/sources?limit=15'
          : view === 'destinations'
            ? '/api/netflow/top/destinations?limit=15'
            : '/api/netflow/top/ports?limit=15';

      const [st, top, atk, flw, diag] = await Promise.all([
        apiJson<{ total_active_sources?: number }>('/api/netflow/stats?limit=50', { signal: controller.signal }),
        apiJson<NetflowTalker[] | { data?: NetflowTalker[] }>(topEndpoint, { signal: controller.signal }),
        apiJson<NetflowAttack[] | { attacks?: NetflowAttack[] } | null>('/api/netflow/attacks', { signal: controller.signal }).catch(() => []),
        apiJson<{ flows?: NetflowFlow[] } | null>('/api/netflow/flows?limit=60', { signal: controller.signal }).catch(() => ({ flows: [] })),
        apiJson<PipelineDiag>('/api/netflow/diagnostics/pipeline', { signal: controller.signal }).catch(() => null)
      ]);
      if (controller.signal.aborted) return;

      setTotalSources(st.total_active_sources ?? 0);
      setTalkers(Array.isArray(top) ? top : top?.data || []);
      setAttacks(Array.isArray(atk) ? atk : atk?.attacks || []);
      setFlows(flw?.flows || []);
      setPipeline(diag);
      setErrorMsg(null);
      onServiceDot('netflow', 'ok');
    } catch (err) {
      if (controller.signal.aborted) return;
      setErrorMsg((err as Error).message || 'netflow-engine unreachable');
      onServiceDot('netflow', 'err');
    }
  }, [onServiceDot, view]);

  useEffect(() => {
    void load();
    const id = window.setInterval(() => void load(), 5000);
    return () => window.clearInterval(id);
  }, [load]);

  async function submitBlock(e: React.FormEvent) {
    e.preventDefault();
    const target = blockIP.trim();
    if (!target) return;
    try {
      await apiJson('/api/netflow/block', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip: target })
      });
      onNotify(`NetFlow block queued for ${target}`);
      const res = await fetch(`/api/netflow/mitigation/script/${encodeURIComponent(target)}`);
      if (res.ok) {
        const raw = await res.text();
        try {
          const parsed = JSON.parse(raw) as { script?: string };
          setScriptText(parsed.script || raw);
        } catch {
          setScriptText(raw);
        }
      }
      setBlockIP('');
      void load();
    } catch (err) {
      onNotify(`Block failed: ${(err as Error).message}`, 'err');
    }
  }

  async function loadScript(ip: string) {
    try {
      const res = await fetch(`/api/netflow/mitigation/script/${encodeURIComponent(ip)}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const raw = await res.text();
      try {
        const parsed = JSON.parse(raw) as { script?: string };
        setScriptText(parsed.script || raw);
      } catch {
        setScriptText(raw);
      }
    } catch {
      onNotify('Failed to generate MikroTik script', 'err');
    }
  }

  const totalPPS = talkers.reduce((sum, t) => sum + Number(t.PPS ?? t.pps ?? t.count ?? t.packets ?? 0), 0);
  const totalBPS = talkers.reduce((sum, t) => sum + Number(t.BPS ?? t.bps ?? t.bytes ?? 0), 0);

  const talkerBars = talkers.map((t) => {
    const label =
      t.ip ||
      t.src_ip ||
      t.dst_ip ||
      (t.SrcIP !== undefined ? formatNetflowIP(t.SrcIP) : t.port !== undefined ? `Port ${t.port}` : 'unknown');
    const bps = Number(t.BPS ?? t.bps ?? t.bytes ?? 0);
    return {
      label,
      value: Number(t.PPS ?? t.pps ?? t.count ?? t.packets ?? 0),
      subtitle: bps > 0 ? formatCompactBytes(bps) : undefined
    };
  });

  const fmt = (n?: number) => Number(n ?? 0).toLocaleString();
  const proto = pipeline?.analyzer?.protocol_breakdown || {};
  const floodBars = FLOOD_VECTORS.map((v) => ({ label: v.label, value: Number(proto[v.key] || 0) }))
    .filter((v) => v.value > 0)
    .sort((a, b) => b.value - a.value);
  const floodTotal = floodBars.reduce((sum, v) => sum + v.value, 0);

  const healthTiles = pipeline
    ? [
        {
          label: 'Packets received',
          value: fmt(pipeline.collector?.packets_received),
          hint: `${fmt(pipeline.netflow_v5?.packets_total)} NetFlow v5`
        },
        {
          label: 'Packets dropped',
          value: fmt(pipeline.collector?.packets_dropped),
          hint: `${fmt(pipeline.collector?.read_errors)} read errors`
        },
        {
          label: 'Parse errors',
          value: fmt(pipeline.parser?.parse_errors),
          hint: `${fmt(pipeline.parser?.flow_records_dropped)} records dropped`
        },
        {
          label: 'Collector queue',
          value: `${Number(pipeline.collector_queue?.queue_fill_pct ?? 0).toFixed(1)}%`,
          hint: `${fmt(pipeline.collector_queue?.queue_len)} / ${fmt(pipeline.collector_queue?.queue_capacity)} buffered`
        },
        {
          label: 'Parser queue',
          value: pipeline.parser_queue ? `${Number(pipeline.parser_queue.queue_fill_pct ?? 0).toFixed(1)}%` : 'sync',
          hint: pipeline.parser_queue ? `${fmt(pipeline.parser_queue.queue_len)} buffered` : 'inline parse'
        },
        {
          label: 'v9 templates',
          value: fmt(pipeline.netflow_v9?.template_count),
          hint: `${fmt(pipeline.netflow_v9?.template_misses)} misses · ${fmt(pipeline.netflow_v9?.packets_invalid)} invalid`
        },
        {
          label: 'IPFIX templates',
          value: fmt(pipeline.ipfix?.template_count),
          hint: `${fmt(pipeline.ipfix?.template_misses)} misses · ${fmt(pipeline.ipfix?.packets_invalid)} invalid`
        },
        {
          label: 'Detector states',
          value: fmt(pipeline.detector?.active_attack_states),
          hint: `${fmt(pipeline.detector?.buffered_attacks_in_mem)} buffered attacks`
        }
      ]
    : [];

  const filteredFlows = flows.filter((f) => {
    if (!flowQuery.trim()) return true;
    const q = flowQuery.trim().toLowerCase();
    const src = formatNetflowIP(f.src_ip ?? f.SrcIP);
    const dst = formatNetflowIP(f.dst_ip ?? f.DstIP);
    return (
      src.includes(q) ||
      dst.includes(q) ||
      String(f.dst_port ?? f.DstPort ?? '').includes(q) ||
      String(f.src_port ?? f.SrcPort ?? '').includes(q)
    );
  });

  return (
    <div className="space-y-5">
      {errorMsg && (
        <div className="rounded-[5px] border-2 border-[#FF4785] bg-[#2B121C] px-4 py-2.5 text-xs text-[#FFD3E2]">
          NetFlow engine unreachable through the proxy — check <span className="font-mono-tech">NETFLOW_API_URL</span> (default :8080).
          <div className="mt-1 break-all font-mono-tech text-[11px] text-[#FFB2C8]">{proxyDetail(errorMsg)}</div>
        </div>
      )}

      {/* NetFlow KPI Row */}
      <section className="grid grid-cols-2 gap-3 lg:grid-cols-4" aria-label="NetFlow Key Metrics">
        <Card className="grunge-card-lime">
          <div className="text-[11px] font-bold uppercase text-[#9E9A8E]">Active Sources</div>
          <div className="mt-1 font-mono-tech text-2xl font-extrabold text-[#C8FF2E]">{totalSources.toLocaleString()}</div>
          <div className="mt-1 text-[11px] text-[#9E9A8E]">NetFlow v5 / v9 / IPFIX</div>
        </Card>

        <Card>
          <div className="text-[11px] font-bold uppercase text-[#9E9A8E]">Top Talkers PPS</div>
          <div className="mt-1 font-mono-tech text-2xl font-extrabold text-[#16AEC7]">{totalPPS.toLocaleString()}</div>
          <div className="mt-1 text-[11px] text-[#9E9A8E]">{formatCompactBytes(totalBPS)} volume</div>
        </Card>

        <Card className="grunge-card-pink">
          <div className="text-[11px] font-bold uppercase text-[#9E9A8E]">Detected Attacks</div>
          <div className="mt-1 font-mono-tech text-2xl font-extrabold text-[#FF4785]">{attacks.length}</div>
          <div className="mt-1 text-[11px] text-[#9E9A8E]">SYN / DNS / Amp detectors</div>
        </Card>

        <Card>
          <div className="text-[11px] font-bold uppercase text-[#9E9A8E]">Recent Flows</div>
          <div className="mt-1 font-mono-tech text-2xl font-extrabold text-[#F4F1EA]">{flows.length}</div>
          <div className="mt-1 text-[11px] text-[#9E9A8E]">
            Pipeline: {pipeline ? 'CONNECTED' : 'STANDBY'}
          </div>
        </Card>
      </section>

      {/* Top Talkers Chart + Instant Block / MikroTik */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <div>
              <CardTitle>
                <Zap className="mr-1 inline h-4 w-4 text-[#C8FF2E]" />
                NetFlow Top Talkers
              </CardTitle>
              <CardDescription>Toggle sources, destinations, or target ports.</CardDescription>
            </div>
            <div className="flex gap-1">
              {(['sources', 'destinations', 'ports'] as TalkerView[]).map((k) => (
                <Button
                  key={k}
                  type="button"
                  size="sm"
                  variant={view === k ? 'default' : 'outline'}
                  onClick={() => setView(k)}
                >
                  {k}
                </Button>
              ))}
            </div>
          </CardHeader>
          <RankedBarChart
            items={talkerBars}
            valueSuffix=" pps"
            emptyMessage="No NetFlow talkers recorded yet."
            onSelectItem={(label) => {
              if (!label.startsWith('Port ')) setBlockIP(label);
            }}
          />
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <ShieldBan className="h-4 w-4 text-[#FF2E88]" />
              <div>
                <CardTitle>DDoS Block &amp; MikroTik Script</CardTitle>
                <CardDescription>Push IP block to NetFlow mitigator and generate RouterOS rules.</CardDescription>
              </div>
            </div>
          </CardHeader>

          <form className="mb-3 flex gap-2" onSubmit={(e) => void submitBlock(e)}>
            <Input
              value={blockIP}
              onChange={(e) => setBlockIP(e.target.value)}
              placeholder="Public IPv4 (e.g. 203.0.113.55)"
              aria-label="IPv4 address to block"
            />
            <Button type="submit" variant="chaos">Block IP</Button>
          </form>

          {scriptText && (
            <div className="mb-3 rounded-[5px] border-2 border-[#323644] bg-[#0B0B0D] p-2.5">
              <div className="mb-1 flex items-center gap-1.5 text-[10px] font-bold uppercase text-[#C8FF2E]">
                <Terminal className="h-3.5 w-3.5" /> MikroTik Mitigation Snippet
              </div>
              <pre className="overflow-x-auto font-mono-tech text-[11px] text-[#E9E5DC]">{scriptText}</pre>
            </div>
          )}

          <div className="text-[11px] font-bold uppercase text-[#9E9A8E]">Active / Recent Attacks</div>
          <div className="mt-2 max-h-48 space-y-1.5 overflow-y-auto">
            {attacks.length === 0 ? (
              <div className="rounded-[5px] border border-dashed border-[#2C2F3A] py-5 text-center text-xs text-[#78746B]">
                No anomalies flagged by NetFlow detector.
              </div>
            ) : (
              attacks.map((a, idx) => {
                const ip = a.source_ip || a.src_ip || a.target_ip || a.dst_ip || '';
                return (
                  <div key={a.id || idx} className="flex items-center justify-between gap-2 rounded-[4px] border border-[#FF4785]/50 bg-[#25111B] px-3 py-2 text-xs">
                    <div>
                      <div className="flex items-center gap-1.5 font-bold text-[#FFD0E0]">
                        <Flame className="h-3.5 w-3.5 text-[#FF4785]" />
                        {a.attack_type || a.type || 'FLOOD'} · <span className="font-mono-tech">{ip}</span>
                      </div>
                      <div className="font-mono-tech text-[10px] text-[#E6A3BC]">
                        {(a.pps ?? 0).toLocaleString()} PPS · {formatCompactBytes(a.bps ?? 0)}/s
                      </div>
                    </div>
                    {ip && (
                      <Button type="button" size="sm" variant="outline" onClick={() => void loadScript(ip)}>
                        Script
                      </Button>
                    )}
                  </div>
                );
              })
            )}
          </div>
        </Card>
      </div>

      {/* Flood Vector Telemetry + Exporter Pipeline Health */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <div>
              <CardTitle>
                <Flame className="mr-1 inline h-4 w-4 text-[#FF4785]" />
                Flood Vector Telemetry
              </CardTitle>
              <CardDescription>Protocol signatures counted by the analyzer across active flow windows.</CardDescription>
            </div>
            <Badge variant="magenta">{floodTotal.toLocaleString()} hits</Badge>
          </CardHeader>
          <RankedBarChart
            items={floodBars}
            valueSuffix=" hits"
            emptyMessage="No flood signatures counted yet — send NetFlow traffic to :2055."
          />
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <Activity className="h-4 w-4 text-[#16AEC7]" />
              <div>
                <CardTitle>Exporter Pipeline Health</CardTitle>
                <CardDescription>Collector, parser and template caches straight from the live engine.</CardDescription>
              </div>
            </div>
            <Badge variant={pipeline ? 'ok' : 'default'}>{pipeline ? 'LIVE' : 'STANDBY'}</Badge>
          </CardHeader>
          {healthTiles.length === 0 ? (
            <div className="flex h-40 items-center justify-center rounded-[5px] border-2 border-dashed border-[#2C2F3A] bg-[#0D0E12] px-4 text-center text-xs text-[#9E9A8E]">
              Pipeline diagnostics unavailable — is netflow-engine reachable on :8080?
            </div>
          ) : (
            <div className="grid grid-cols-2 gap-2">
              {healthTiles.map((tile) => (
                <div key={tile.label} className="rounded-[4px] border border-[#2C2F3A] bg-[#0D0E12] px-2.5 py-2">
                  <div className="text-[10px] font-bold uppercase text-[#9E9A8E]">{tile.label}</div>
                  <div className="font-mono-tech text-base font-extrabold text-[#F4F1EA]">{tile.value}</div>
                  <div className="text-[10px] text-[#78746B]">{tile.hint}</div>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>

      {/* Recent Flows Table */}
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Recent Flows Feed</CardTitle>
            <CardDescription>Filter parsed NetFlow v5 / v9 / IPFIX packets by IP or port.</CardDescription>
          </div>
          <div className="flex items-center gap-2">
            <Input
              value={flowQuery}
              onChange={(e) => setFlowQuery(e.target.value)}
              placeholder="Filter IP or port..."
              aria-label="Filter recent flows"
              className="w-56"
            />
            <Badge variant="default">{filteredFlows.length} flows</Badge>
          </div>
        </CardHeader>

        <TableWrap className="max-h-80 overflow-y-auto">
          <Table>
            <TableHead>
              <TableRow>
                <TableHeaderCell>Source</TableHeaderCell>
                <TableHeaderCell>Destination</TableHeaderCell>
                <TableHeaderCell>Proto</TableHeaderCell>
                <TableHeaderCell className="text-right">Packets</TableHeaderCell>
                <TableHeaderCell className="text-right">Bytes</TableHeaderCell>
                <TableHeaderCell>Exporter</TableHeaderCell>
              </TableRow>
            </TableHead>
            <tbody>
              {filteredFlows.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={6} className="py-6 text-center text-[#9E9A8E]">
                    No recent flows available.
                  </TableCell>
                </TableRow>
              ) : (
                filteredFlows.map((f, idx) => {
                  const proto = f.protocol ?? f.Protocol;
                  const pkts = f.packets ?? f.Packets ?? 0;
                  const bytes = f.bytes ?? f.Bytes ?? 0;
                  const srcIP = formatNetflowIP(f.src_ip ?? f.SrcIP);
                  const dstIP = formatNetflowIP(f.dst_ip ?? f.DstIP);
                  const srcPort = f.src_port ?? f.SrcPort ?? 0;
                  const dstPort = f.dst_port ?? f.DstPort ?? 0;
                  const exp = f.exporter_vendor || f.ExporterVendor || f.flow_version || (f.FlowVersion ? `v${f.FlowVersion}` : 'netflow');
                  return (
                    <TableRow key={idx}>
                      <TableCell className="font-mono-tech">{srcIP}:{srcPort}</TableCell>
                      <TableCell className="font-mono-tech">{dstIP}:{dstPort}</TableCell>
                      <TableCell>
                        <Badge variant="cyan">{proto === 6 ? 'TCP' : proto === 17 ? 'UDP' : proto === 1 ? 'ICMP' : String(proto ?? '-')}</Badge>
                      </TableCell>
                      <TableCell className="text-right font-mono-tech">{pkts.toLocaleString()}</TableCell>
                      <TableCell className="text-right font-mono-tech">{formatCompactBytes(bytes)}</TableCell>
                      <TableCell className="text-xs text-[#9E9A8E]">{exp}</TableCell>
                    </TableRow>
                  );
                })
              )}
            </tbody>
          </Table>
        </TableWrap>
      </Card>
    </div>
  );
}
