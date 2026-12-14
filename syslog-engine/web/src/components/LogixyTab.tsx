import { useCallback, useEffect, useRef, useState } from 'react';
import { Radio, RefreshCw, Search, Trash2 } from 'lucide-react';
import { apiJson, type LogixyRecord } from '@/api';
import { useDebouncedValue } from '@/lib/useDebouncedValue';
import { RankedBarChart } from '@/components/charts/RankedBarChart';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Select } from '@/components/ui/select';
import { Table, TableCell, TableHead, TableHeaderCell, TableRow, TableWrap } from '@/components/ui/table';

interface LogixyTabProps {
  onNotify: (msg: string, kind?: 'ok' | 'err') => void;
  onServiceDot: (svc: 'syslog' | 'netflow' | 'bgp' | 'logixy', state: 'ok' | 'warn' | 'err') => void;
}

interface LogixyStatsPayload {
  data?: {
    cache?: {
      count?: number;
      maxSize?: number;
      size?: number;
      capacity?: number;
      utilization?: number;
      bySeverity?: Record<string, number>;
      byHostname?: Record<string, number>;
    };
    clickhouse?: {
      total?: number;
      bySeverity?: Record<string, number>;
      byHostname?: Record<string, number>;
    };
  };
}

export function LogixyTab({ onNotify, onServiceDot }: LogixyTabProps) {
  const [logs, setLogs] = useState<LogixyRecord[]>([]);
  const [hosts, setHosts] = useState<string[]>([]);
  const [stats, setStats] = useState<LogixyStatsPayload['data'] | null>(null);
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [hostname, setHostname] = useState('');
  const [source, setSource] = useState('cache');
  const [streamOn, setStreamOn] = useState(true);

  const debouncedSearch = useDebouncedValue(search, 350);
  const abortRef = useRef<AbortController | null>(null);
  // SSE gate reads the latest filters without reconnecting the stream each keystroke.
  const filtersRef = useRef({ source, severity, hostname, search });
  filtersRef.current = { source, severity, hostname, search };

  const load = useCallback(async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    try {
      const qs = new URLSearchParams({ limit: '100', source });
      if (debouncedSearch.trim()) qs.set('search', debouncedSearch.trim());
      if (severity !== '') qs.set('severity', severity);
      if (hostname) qs.set('hostname', hostname);

      const [logsRes, statsRes, hostsRes] = await Promise.all([
        apiJson<{ data?: LogixyRecord[] }>(`/api/logixy/api/logs?${qs.toString()}`, { signal: controller.signal }),
        apiJson<LogixyStatsPayload>('/api/logixy/api/stats', { signal: controller.signal }).catch(() => ({ data: undefined })),
        apiJson<{ data?: string[] }>('/api/logixy/api/hosts', { signal: controller.signal }).catch(() => ({ data: [] }))
      ]);
      if (controller.signal.aborted) return;

      setLogs(logsRes.data || []);
      setStats(statsRes.data || null);
      setHosts(hostsRes.data || []);
      onServiceDot('logixy', 'ok');
    } catch {
      if (controller.signal.aborted) return;
      onServiceDot('logixy', 'err');
    }
  }, [debouncedSearch, hostname, onServiceDot, severity, source]);

  useEffect(() => {
    void load();
  }, [load]);

  // Live SSE stream via proxy
  useEffect(() => {
    if (!streamOn) return;
    const es = new EventSource('/api/logixy/api/logs/stream');
    es.onmessage = (ev) => {
      try {
        const parsed = JSON.parse(ev.data) as LogixyRecord & { type?: string };
        if (parsed.type === 'connected' || !parsed.message) return;
        // A cache entry can't satisfy a ClickHouse/aggregate query or active filters.
        const f = filtersRef.current;
        if (f.source !== 'cache' || f.severity !== '' || f.hostname || f.search.trim()) return;
        setLogs((prev) => [parsed, ...prev].slice(0, 120));
      } catch {
        // ignore heartbeat / malformed SSE line
      }
    };
    return () => es.close();
  }, [streamOn]);

  async function clearCache() {
    try {
      await apiJson('/api/logixy/api/cache', { method: 'DELETE' });
      onNotify('Logixy ring buffer cleared');
      void load();
    } catch {
      onNotify('Failed to clear Logixy cache', 'err');
    }
  }

  const cacheStats = stats?.cache;
  const chStats = stats?.clickhouse;
  const sevCounts = (source === 'clickhouse' ? chStats?.bySeverity : cacheStats?.bySeverity) || {};
  const sevNames: Record<string, string> = {
    '0': '0 · emerg',
    '1': '1 · alert',
    '2': '2 · crit',
    '3': '3 · err',
    '4': '4 · warning',
    '5': '5 · notice',
    '6': '6 · info',
    '7': '7 · debug'
  };
  const sevItems = Object.entries(sevCounts).map(([k, value]) => ({
    label: sevNames[k] || k,
    value
  }));
  const chHosts = chStats?.byHostname && Object.keys(chStats.byHostname).length > 0 ? chStats.byHostname : null;
  const hostCounts = chHosts || cacheStats?.byHostname || {};
  const hostOptions = hosts.length > 0 ? hosts : Object.keys(hostCounts);

  const cacheCount = cacheStats?.count ?? cacheStats?.size ?? logs.length;
  const cacheCap = cacheStats?.maxSize ?? cacheStats?.capacity ?? 10000;
  const cacheUtil = cacheStats?.utilization ?? (cacheCap > 0 ? (cacheCount / cacheCap) * 100 : 0);

  return (
    <div className="space-y-5">
      {/* KPI Row */}
      <section className="grid grid-cols-2 gap-3 lg:grid-cols-4" aria-label="Logixy Metrics">
        <Card className="grunge-card-lime">
          <div className="text-[11px] font-bold uppercase text-[#9E9A8E]">Ring Buffer</div>
          <div className="mt-1 font-mono-tech text-2xl font-extrabold text-[#C8FF2E]">
            {cacheCount.toLocaleString()} / {cacheCap.toLocaleString()}
          </div>
          <div className="mt-1 text-[11px] text-[#9E9A8E]">
            {cacheUtil.toFixed(1)}% memory ring used
          </div>
        </Card>

        <Card>
          <div className="text-[11px] font-bold uppercase text-[#9E9A8E]">ClickHouse Total</div>
          <div className="mt-1 font-mono-tech text-2xl font-extrabold text-[#16AEC7]">
            {(chStats?.total ?? 0).toLocaleString()}
          </div>
          <div className="mt-1 text-[11px] text-[#9E9A8E]">{hostOptions.length} distinct hosts</div>
        </Card>

        <Card>
          <div className="text-[11px] font-bold uppercase text-[#9E9A8E]">SSE Stream</div>
          <div className="mt-2 flex items-center gap-2">
            <Button
              type="button"
              size="sm"
              variant={streamOn ? 'default' : 'outline'}
              onClick={() => setStreamOn((v) => !v)}
            >
              <Radio className="h-3.5 w-3.5" /> {streamOn ? 'LIVE STREAM ON' : 'PAUSED'}
            </Button>
          </div>
        </Card>

        <Card>
          <div className="text-[11px] font-bold uppercase text-[#9E9A8E]">Cache Control</div>
          <div className="mt-2 flex gap-2">
            <Button type="button" size="sm" variant="outline" onClick={() => void load()}>
              <RefreshCw className="h-3.5 w-3.5" /> Reload
            </Button>
            <Button type="button" size="sm" variant="destructive" onClick={() => void clearCache()}>
              <Trash2 className="h-3.5 w-3.5" /> Clear
            </Button>
          </div>
        </Card>
      </section>

      {/* Severity & Host Aggregations */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <div>
              <CardTitle>Log Severity Distribution</CardTitle>
              <CardDescription>Click a severity bucket to filter the live feed.</CardDescription>
            </div>
          </CardHeader>
          <RankedBarChart
            items={sevItems}
            emptyMessage="No severity counts yet."
            onSelectItem={(k) => {
              const map: Record<string, string> = { emerg: '0', alert: '1', crit: '2', err: '3', warning: '4', notice: '5', info: '6', debug: '7' };
              const prefix = k.split(' ')[0];
              const next = /^[0-7]$/.test(prefix) ? prefix : map[k];
              if (next !== undefined) setSeverity(severity === next ? '' : next);
            }}
            activeLabel={severity ? sevNames[severity] || severity : ''}
          />
        </Card>

        <Card>
          <CardHeader>
            <div>
              <CardTitle>Top Logging Hosts</CardTitle>
              <CardDescription>Aggregated host log volume (ClickHouse / RAM ring).</CardDescription>
            </div>
          </CardHeader>
          <RankedBarChart
            items={Object.entries(hostCounts).map(([label, value]) => ({ label, value }))}
            emptyMessage="No ClickHouse host aggregates available."
            onSelectItem={(h) => setHostname(hostname === h ? '' : h)}
            activeLabel={hostname}
          />
        </Card>
      </div>

      {/* Filter & Stream Table */}
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Logixy Syslog Stream (:5150/udp)</CardTitle>
            <CardDescription>Query ring buffer or ClickHouse historical records.</CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Select value={source} onChange={(e) => setSource(e.target.value)} aria-label="Logixy source" className="w-32">
              <option value="cache">RAM Cache</option>
              <option value="all">Merged All</option>
              <option value="clickhouse">ClickHouse</option>
            </Select>
            <Select value={severity} onChange={(e) => setSeverity(e.target.value)} aria-label="Log severity" className="w-36">
              <option value="">All severities</option>
              <option value="0">0 - Emergency</option>
              <option value="1">1 - Alert</option>
              <option value="2">2 - Critical</option>
              <option value="3">3 - Error</option>
              <option value="4">4 - Warning</option>
              <option value="5">5 - Notice</option>
              <option value="6">6 - Info</option>
              <option value="7">7 - Debug</option>
            </Select>
            <Select value={hostname} onChange={(e) => setHostname(e.target.value)} aria-label="Hostname filter" className="w-40">
              <option value="">All hosts</option>
              {hostOptions.map((h) => (
                <option key={h} value={h}>{h}</option>
              ))}
            </Select>
            <div className="flex gap-1">
              <Input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && void load()}
                placeholder="Search message..."
                aria-label="Search syslog text"
                className="w-48"
              />
              <Button type="button" size="sm" variant="default" onClick={() => void load()}>
                <Search className="h-3.5 w-3.5" /> Query
              </Button>
            </div>
          </div>
        </CardHeader>

        <TableWrap className="max-h-96 overflow-y-auto">
          <Table>
            <TableHead>
              <TableRow>
                <TableHeaderCell>Time</TableHeaderCell>
                <TableHeaderCell>Host</TableHeaderCell>
                <TableHeaderCell>Severity</TableHeaderCell>
                <TableHeaderCell>Tag</TableHeaderCell>
                <TableHeaderCell>Message</TableHeaderCell>
              </TableRow>
            </TableHead>
            <tbody>
              {logs.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={5} className="py-6 text-center text-[#9E9A8E]">No logs matched current filter.</TableCell>
                </TableRow>
              ) : (
                logs.map((row, idx) => (
                  <TableRow key={row.id || idx}>
                    <TableCell className="whitespace-nowrap font-mono-tech text-[#9E9A8E]">
                      {row.timestamp ? new Date(row.timestamp).toLocaleTimeString() : '--'}
                    </TableCell>
                    <TableCell className="font-mono-tech font-bold">{row.hostname || row.sourceIP || '-'}</TableCell>
                    <TableCell>
                      <Badge variant={(row.severity ?? 6) <= 3 ? 'danger' : (row.severity ?? 6) === 4 ? 'magenta' : 'default'}>
                        {row.severityName || String(row.severity ?? 6)}
                      </Badge>
                    </TableCell>
                    <TableCell className="font-mono-tech text-[#16AEC7]">{row.tag || '-'}</TableCell>
                    <TableCell className="max-w-xl break-all font-mono-tech">{row.message || ''}</TableCell>
                  </TableRow>
                ))
              )}
            </tbody>
          </Table>
        </TableWrap>
      </Card>
    </div>
  );
}
