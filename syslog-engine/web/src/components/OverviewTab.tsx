import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  BookmarkPlus,
  Database,
  Download,
  Filter,
  Play,
  Plus,
  Radar,
  RefreshCw,
  Search,
  ShieldAlert,
  Trash2,
  Webhook
} from 'lucide-react';
import {
  apiJson,
  formatUptime,
  type AnalyticsResponse,
  type BlocklistEntry,
  type CollectivePattern,
  type CollectivePatternsResponse,
  type DomainRule,
  type SavedFilter,
  type SenderHost,
  type StatsResponse,
  type StorageSummary,
  type UnmappedASNsResponse,
  type WebhookRule
} from '@/api';
import { EntropyScatterChart } from '@/components/charts/EntropyScatterChart';
import { RankedBarChart } from '@/components/charts/RankedBarChart';
import { SeriesPulseChart } from '@/components/charts/SeriesPulseChart';
import { useDebouncedValue } from '@/lib/useDebouncedValue';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Select } from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { Table, TableCell, TableHead, TableHeaderCell, TableRow, TableWrap } from '@/components/ui/table';

interface OverviewTabProps {
  refreshToken: number;
  onNotify: (msg: string, kind?: 'ok' | 'err') => void;
  onServiceDot: (svc: 'syslog' | 'netflow' | 'bgp' | 'logixy', state: 'ok' | 'warn' | 'err') => void;
  onEditSender: (sender: SenderHost) => void;
}

export function OverviewTab({ refreshToken, onNotify, onServiceDot, onEditSender }: OverviewTabProps) {
  const [stats, setStats] = useState<StatsResponse | null>(null);
  const [storage, setStorage] = useState<StorageSummary | null>(null);
  const [senders, setSenders] = useState<SenderHost[]>([]);
  const [webhooks, setWebhooks] = useState<WebhookRule[]>([]);
  const [blockSummary, setBlockSummary] = useState<Record<string, number>>({});
  const [ignoredDomains, setIgnoredDomains] = useState<string[]>([]);
  const [domainRules, setDomainRules] = useState<DomainRule[]>([]);
  const [savedFilters, setSavedFilters] = useState<SavedFilter[]>([]);
  const [analytics, setAnalytics] = useState<AnalyticsResponse | null>(null);
  const [blockSearchHits, setBlockSearchHits] = useState<BlocklistEntry[]>([]);
  const [patterns, setPatterns] = useState<CollectivePattern[]>([]);
  const [asnData, setAsnData] = useState<UnmappedASNsResponse | null>(null);

  // Custom filter controls
  const [fWindow, setFWindow] = useState('1h');
  const [fGroupBy, setFGroupBy] = useState('domain');
  const [fSender, setFSender] = useState('');
  const [fCategory, setFCategory] = useState('');
  const [fClient, setFClient] = useState('');
  const [fDomain, setFDomain] = useState('');
  const [fTld, setFTld] = useState('');
  const [fThreatOnly, setFThreatOnly] = useState(false);
  const [presetName, setPresetName] = useState('');

  // Ops inputs
  const [newIgnore, setNewIgnore] = useState('');
  const [ruleDomain, setRuleDomain] = useState('');
  const [ruleCat, setRuleCat] = useState('Malware');
  const [blQuery, setBlQuery] = useState('');
  const [whName, setWhName] = useState('');
  const [whUrl, setWhUrl] = useState('');

  // Debounce free-text filters so each keystroke doesn't refire the analytics query.
  const debouncedClient = useDebouncedValue(fClient);
  const debouncedDomain = useDebouncedValue(fDomain);

  const buildAnalyticsQS = useCallback(
    (format?: string, raw?: boolean) => {
      const p = new URLSearchParams();
      p.set('window', fWindow);
      p.set('groupBy', fGroupBy);
      if (!format) p.set('limit', '20');
      if (fSender) p.set('sender', fSender);
      if (fCategory) p.set('category', fCategory);
      const client = (raw ? fClient : debouncedClient).trim();
      const domain = (raw ? fDomain : debouncedDomain).trim();
      if (client) p.set('client', client);
      if (domain) p.set('domain', domain);
      if (fTld) p.set('tld', fTld);
      if (fThreatOnly) p.set('threatOnly', 'true');
      if (format) p.set('format', format);
      return p.toString();
    },
    [fWindow, fGroupBy, fSender, fCategory, debouncedClient, debouncedDomain, fClient, fDomain, fTld, fThreatOnly]
  );

  const loadAnalytics = useCallback(async () => {
    try {
      const res = await apiJson<AnalyticsResponse>(`/api/v1/analytics?${buildAnalyticsQS()}`);
      setAnalytics(res);
    } catch {
      // keep previous analytics snapshot on transient failure
    }
  }, [buildAnalyticsQS]);

  const loadAll = useCallback(async () => {
    try {
      const [s, stg, snd, wh, bl, ig, dr, flt, cp, asn] = await Promise.all([
        apiJson<StatsResponse>('/api/v1/stats'),
        apiJson<StorageSummary>('/api/v1/storage').catch(() => ({ backend: 'sqlite' })),
        apiJson<{ senders: SenderHost[] }>('/api/v1/senders/hosts'),
        apiJson<{ webhooks: WebhookRule[] }>('/api/v1/webhooks'),
        apiJson<{ summary: Record<string, number> }>('/api/v1/blocklists'),
        apiJson<{ domains: string[] }>('/api/v1/ignored-domains'),
        apiJson<{ rules: DomainRule[] }>('/api/v1/domain-threats/rules'),
        apiJson<{ filters: SavedFilter[] }>('/api/v1/filters'),
        apiJson<CollectivePatternsResponse>('/api/v1/collective-patterns?limit=12').catch(() => ({ total: 0, patterns: [] })),
        apiJson<UnmappedASNsResponse>('/api/v1/unmapped-asns?limit=10').catch(() => null)
      ]);
      setStats(s);
      setStorage(stg);
      setSenders(snd.senders || []);
      setWebhooks(wh.webhooks || []);
      setBlockSummary(bl.summary || {});
      setIgnoredDomains(ig.domains || []);
      setDomainRules(dr.rules || []);
      setSavedFilters(flt.filters || []);
      setPatterns(cp.patterns || []);
      setAsnData(asn);
      onServiceDot('syslog', 'ok');
    } catch {
      onServiceDot('syslog', 'err');
    }
  }, [onServiceDot]);

  useEffect(() => {
    void loadAll();
    const id = window.setInterval(() => void loadAll(), 5000);
    return () => window.clearInterval(id);
  }, [loadAll, refreshToken]);

  useEffect(() => {
    void loadAnalytics();
    const id = window.setInterval(() => void loadAnalytics(), 5000);
    return () => window.clearInterval(id);
  }, [loadAnalytics, refreshToken]);

  async function saveFilterPreset(e: React.FormEvent) {
    e.preventDefault();
    if (!presetName.trim()) {
      onNotify('Enter a preset name first', 'err');
      return;
    }
    try {
      await apiJson('/api/v1/filters', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: presetName.trim(),
          engine: 'syslog',
          query: {
            window: fWindow,
            groupBy: fGroupBy,
            sender: fSender,
            category: fCategory,
            client: fClient.trim(),
            domain: fDomain.trim(),
            tld: fTld,
            threatOnly: fThreatOnly
          }
        })
      });
      setPresetName('');
      onNotify('Filter preset saved to SQLite');
      void loadAll();
    } catch {
      onNotify('Failed to save preset', 'err');
    }
  }

  function applyPreset(p: SavedFilter) {
    setFWindow(p.query.window || '1h');
    setFGroupBy(p.query.groupBy || 'domain');
    setFSender(p.query.sender || '');
    setFCategory(p.query.category || '');
    setFClient(p.query.client || '');
    setFDomain(p.query.domain || '');
    setFTld(p.query.tld || '');
    setFThreatOnly(!!p.query.threatOnly);
    onNotify(`Loaded preset: ${p.name}`);
  }

  async function deletePreset(id: string) {
    try {
      await apiJson(`/api/v1/filters/${encodeURIComponent(id)}`, { method: 'DELETE' });
      void loadAll();
    } catch {
      onNotify('Failed to delete preset', 'err');
    }
  }

  async function searchBlocklists(e: React.FormEvent) {
    e.preventDefault();
    try {
      const res = await apiJson<{ entries: BlocklistEntry[] }>(
        `/api/v1/blocklists/search?q=${encodeURIComponent(blQuery.trim())}&limit=30`
      );
      setBlockSearchHits(res.entries || []);
    } catch {
      onNotify('Blocklist search failed', 'err');
    }
  }

  async function reloadBlocklists() {
    try {
      await apiJson('/api/v1/blocklists/reload', { method: 'POST' });
      onNotify('Blocklists reloaded');
      void loadAll();
    } catch {
      onNotify('Failed to reload blocklists', 'err');
    }
  }

  async function addDomainRule(e: React.FormEvent) {
    e.preventDefault();
    if (!ruleDomain.trim()) return;
    try {
      await apiJson('/api/v1/domain-threats/rules', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain: ruleDomain.trim(), category: ruleCat, type: 'Threats' })
      });
      setRuleDomain('');
      onNotify('Domain rule saved to SQLite');
      void loadAll();
    } catch {
      onNotify('Failed to add domain rule', 'err');
    }
  }

  async function deleteDomainRule(domain: string) {
    try {
      await apiJson(`/api/v1/domain-threats/rules/${encodeURIComponent(domain)}`, { method: 'DELETE' });
      onNotify(`Removed rule ${domain}`);
      void loadAll();
    } catch {
      onNotify('Failed to delete rule', 'err');
    }
  }

  async function addIgnored(e: React.FormEvent) {
    e.preventDefault();
    if (!newIgnore.trim()) return;
    try {
      await apiJson('/api/v1/ignored-domains', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain: newIgnore.trim() })
      });
      setNewIgnore('');
      onNotify('Ignored domain saved to SQLite');
      void loadAll();
    } catch {
      onNotify('Failed to ignore domain', 'err');
    }
  }

  async function deleteIgnored(domain: string) {
    try {
      await apiJson(`/api/v1/ignored-domains/${encodeURIComponent(domain)}`, { method: 'DELETE' });
      void loadAll();
    } catch {
      onNotify('Failed to remove ignored domain', 'err');
    }
  }

  async function togglePermit(ip: string, permit: boolean) {
    try {
      await apiJson(`/api/v1/senders/hosts/${encodeURIComponent(ip)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ permit: !permit })
      });
      onNotify('Sender updated');
      void loadAll();
    } catch {
      onNotify('Failed to update sender', 'err');
    }
  }

  async function deleteSender(ip: string) {
    try {
      await apiJson(`/api/v1/senders/hosts/${encodeURIComponent(ip)}`, { method: 'DELETE' });
      onNotify(`Deleted sender ${ip}`);
      void loadAll();
    } catch {
      onNotify('Failed to delete sender', 'err');
    }
  }

  async function createWebhook(e: React.FormEvent) {
    e.preventDefault();
    if (!whName.trim() || !whUrl.trim()) {
      onNotify('Webhook name and endpoint required', 'err');
      return;
    }
    try {
      await apiJson('/api/v1/webhooks', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: whName.trim(),
          enabled: true,
          type: 'url',
          url: { endpoint: whUrl.trim(), method: 'POST' },
          triggers: { onThreat: true, onNewSender: false, onHighQpm: false, qpmThreshold: 1000 },
          cooldownMs: 60000
        })
      });
      setWhName('');
      setWhUrl('');
      onNotify('Webhook rule saved');
      void loadAll();
    } catch {
      onNotify('Failed to create webhook', 'err');
    }
  }

  async function toggleWebhook(id: string) {
    try {
      await apiJson(`/api/v1/webhooks/${encodeURIComponent(id)}/toggle`, { method: 'PATCH' });
      void loadAll();
    } catch {
      onNotify('Failed to toggle webhook', 'err');
    }
  }

  async function testWebhook(id: string) {
    try {
      await apiJson(`/api/v1/webhooks/${encodeURIComponent(id)}/test`, { method: 'POST' });
      onNotify('Test payload dispatched');
    } catch {
      onNotify('Webhook test failed', 'err');
    }
  }

  async function deleteWebhook(id: string) {
    try {
      await apiJson(`/api/v1/webhooks/${encodeURIComponent(id)}`, { method: 'DELETE' });
      onNotify('Webhook deleted');
      void loadAll();
    } catch {
      onNotify('Failed to delete webhook', 'err');
    }
  }

  const ov = stats?.overview;
  const qr = stats?.queryRate;
  const blockSum = Object.values(blockSummary).reduce((a, b) => a + b, 0);
  const categories = analytics?.topCategories?.length
    ? analytics.topCategories.map((c) => c.key)
    : ['Malware', 'Phishing', 'Spam', 'Tor', 'Botnet/Spam'];

  return (
    <div className="space-y-5">
      {/* KPI Bento Strip */}
      <section className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6" aria-label="Syslog DPI Key Metrics">
        <Card className="grunge-card-lime">
          <div className="text-[11px] font-bold uppercase tracking-wider text-[#9E9A8E]">Total Queries</div>
          <div className="mt-1 font-mono-tech text-2xl font-extrabold text-[#C8FF2E]">
            {(ov?.totalQueries ?? 0).toLocaleString()}
          </div>
          <div className="mt-1 text-[11px] text-[#9E9A8E]">
            {(qr?.averageQps ?? 0).toFixed(2)} QPS · Up {formatUptime(ov?.uptime?.seconds ?? 0)}
          </div>
        </Card>

        <Card className="grunge-card-pink">
          <div className="text-[11px] font-bold uppercase tracking-wider text-[#9E9A8E]">Threat Hits</div>
          <div className="mt-1 font-mono-tech text-2xl font-extrabold text-[#FF4785]">
            {(ov?.totalThreatenedQueries ?? 0).toLocaleString()}
          </div>
          <div className="mt-1 text-[11px] text-[#9E9A8E]">
            {(ov?.threatRate ?? 0).toFixed(2)}% hit rate · {ov?.clientsWithThreats ?? 0} clients
          </div>
        </Card>

        <Card>
          <div className="text-[11px] font-bold uppercase tracking-wider text-[#9E9A8E]">Live QPM</div>
          <div className="mt-1 font-mono-tech text-2xl font-extrabold text-[#F4F1EA]">
            {(qr?.realtimeQpm ?? 0).toLocaleString()}
          </div>
          <div className="mt-1 text-[11px] text-[#9E9A8E]">Peak {(qr?.peakQpm ?? 0).toLocaleString()} / min</div>
        </Card>

        <Card>
          <div className="text-[11px] font-bold uppercase tracking-wider text-[#9E9A8E]">Senders</div>
          <div className="mt-1 font-mono-tech text-2xl font-extrabold text-[#16AEC7]">
            {ov?.activeSenders ?? 0}/{ov?.totalSenders ?? 0}
          </div>
          <div className="mt-1 text-[11px] text-[#9E9A8E]">Active last 5m</div>
        </Card>

        <Card>
          <div className="text-[11px] font-bold uppercase tracking-wider text-[#9E9A8E]">Unique Domains</div>
          <div className="mt-1 font-mono-tech text-2xl font-extrabold text-[#F4F1EA]">
            {(stats?.diversity?.uniqueDomains ?? 0).toLocaleString()}
          </div>
          <div className="mt-1 text-[11px] text-[#9E9A8E]">{blockSum.toLocaleString()} blocklist IOCs</div>
        </Card>

        <Card>
          <div className="flex items-center justify-between text-[11px] font-bold uppercase tracking-wider text-[#9E9A8E]">
            <span>SQLite Config</span>
            <Database className="h-3.5 w-3.5 text-[#C8FF2E]" />
          </div>
          <div className="mt-1 font-mono-tech text-2xl font-extrabold text-[#F4F1EA]">
            {stats?.system?.process?.heapUsed?.formatted ?? '--'}
          </div>
          <div className="mt-1 text-[11px] text-[#9E9A8E]">
            {storage?.backend?.toUpperCase() || 'SQLITE'} · {Object.values(storage?.tables || {}).reduce((a, b) => a + b, 0)} rows
          </div>
        </Card>
      </section>

      {/* Interactive Analytics & Custom Filter Workbench */}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <Badge variant="lime" className="sticker-tilt">
              <Filter className="h-3 w-3" /> QUERY LAB
            </Badge>
            <div>
              <CardTitle>Custom Analytics, Aggregations &amp; Filter Matrix</CardTitle>
              <CardDescription>
                Slice real-time DNS/Syslog events by window, sender, client IP, domain/TLD, or threat category. Save presets to SQLite.
              </CardDescription>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {fTld && (
              <button
                type="button"
                onClick={() => setFTld('')}
                className="inline-flex h-7 items-center gap-1 rounded-[4px] border-2 border-[#9B72F2] bg-[#211A36] px-2 text-[11px] font-bold uppercase text-[#DFD1FF] cursor-pointer"
                aria-label={`Clear TLD filter .${fTld}`}
              >
                TLD .{fTld} ×
              </button>
            )}
            <a
              href={`/api/v1/analytics?${buildAnalyticsQS('csv', true)}`}
              download="dpi-analytics.csv"
              className="inline-flex h-7 items-center gap-1.5 rounded-[5px] border-2 border-[#323644] bg-[#16181F] px-2.5 text-[11px] font-extrabold uppercase tracking-wider text-[#F4F1EA] hover:border-[#C8FF2E] hover:text-[#C8FF2E]"
            >
              <Download className="h-3.5 w-3.5" /> CSV
            </a>
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => {
                setFWindow('1h');
                setFGroupBy('domain');
                setFSender('');
                setFCategory('');
                setFClient('');
                setFDomain('');
                setFTld('');
                setFThreatOnly(false);
              }}
            >
              Reset
            </Button>
          </div>
        </CardHeader>

        {/* Single-row Filter Bar */}
        <div className="mb-3 grid grid-cols-2 gap-2 md:grid-cols-4 lg:grid-cols-7">
          <div>
            <label htmlFor="fltWindow" className="mb-1 block text-[10px] font-bold uppercase text-[#9E9A8E]">Window</label>
            <Select id="fltWindow" value={fWindow} onChange={(e) => setFWindow(e.target.value)}>
              <option value="15m">Last 15m</option>
              <option value="1h">Last 1h</option>
              <option value="6h">Last 6h</option>
              <option value="24h">Last 24h</option>
              <option value="all">All RAM buffer</option>
            </Select>
          </div>

          <div>
            <label htmlFor="fltGroupBy" className="mb-1 block text-[10px] font-bold uppercase text-[#9E9A8E]">Aggregate By</label>
            <Select id="fltGroupBy" value={fGroupBy} onChange={(e) => setFGroupBy(e.target.value)}>
              <option value="domain">Domain</option>
              <option value="tld">TLD (.ru, .xyz...)</option>
              <option value="client">Client IP</option>
              <option value="sender">Sender Host</option>
              <option value="category">Threat Category</option>
            </Select>
          </div>

          <div>
            <label htmlFor="fltSender" className="mb-1 block text-[10px] font-bold uppercase text-[#9E9A8E]">Sender</label>
            <Select id="fltSender" value={fSender} onChange={(e) => setFSender(e.target.value)}>
              <option value="">All senders</option>
              {senders.map((s) => (
                <option key={s.senderIP} value={s.senderIP}>
                  {s.hostname} ({s.senderIP})
                </option>
              ))}
            </Select>
          </div>

          <div>
            <label htmlFor="fltCategory" className="mb-1 block text-[10px] font-bold uppercase text-[#9E9A8E]">Category</label>
            <Select id="fltCategory" value={fCategory} onChange={(e) => setFCategory(e.target.value)}>
              <option value="">All categories</option>
              {categories.map((c) => (
                <option key={c} value={c}>{c}</option>
              ))}
            </Select>
          </div>

          <div>
            <label htmlFor="fltClient" className="mb-1 block text-[10px] font-bold uppercase text-[#9E9A8E]">Client IP</label>
            <Input id="fltClient" value={fClient} onChange={(e) => setFClient(e.target.value)} placeholder="192.168..." />
          </div>

          <div>
            <label htmlFor="fltDomain" className="mb-1 block text-[10px] font-bold uppercase text-[#9E9A8E]">Domain Filter</label>
            <Input id="fltDomain" value={fDomain} onChange={(e) => setFDomain(e.target.value)} placeholder="evil.ru" />
          </div>

          <div className="flex flex-col justify-end">
            <div className="flex h-9 items-center justify-between rounded-[5px] border-2 border-[#2D303C] bg-[#0B0B0D] px-2.5">
              <label htmlFor="fltThreatOnly" className="text-[11px] font-bold uppercase text-[#FF4785]">Threats Only</label>
              <Switch id="fltThreatOnly" checked={fThreatOnly} onCheckedChange={setFThreatOnly} />
            </div>
          </div>
        </div>

        {/* Save Filter Preset + Saved Presets Chips */}
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2 rounded-[5px] border border-[#252834] bg-[#0D0E12] p-2.5">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[10px] font-bold uppercase tracking-wider text-[#9E9A8E]">SQLite Presets:</span>
            {savedFilters.length === 0 ? (
              <span className="text-xs text-[#78746B]">None saved yet</span>
            ) : (
              savedFilters.map((f) => (
                <span key={f.id} className="inline-flex items-center gap-1 rounded-[4px] border border-[#323644] bg-[#161820] px-2 py-0.5 text-xs">
                  <button
                    type="button"
                    className="font-bold text-[#C8FF2E] hover:underline cursor-pointer"
                    onClick={() => applyPreset(f)}
                  >
                    {f.name}
                  </button>
                  <button
                    type="button"
                    className="text-[#9E9A8E] hover:text-[#FF4785] cursor-pointer"
                    aria-label={`Delete preset ${f.name}`}
                    onClick={() => void deletePreset(f.id)}
                  >
                    ×
                  </button>
                </span>
              ))
            )}
          </div>

          <form className="flex items-center gap-1.5" onSubmit={(e) => void saveFilterPreset(e)}>
            <Input
              value={presetName}
              onChange={(e) => setPresetName(e.target.value)}
              placeholder="Preset name..."
              aria-label="Filter preset name"
              className="h-7 w-40 text-xs"
            />
            <Button type="submit" size="sm" variant="default">
              <BookmarkPlus className="h-3.5 w-3.5" /> Save
            </Button>
          </form>
        </div>

        {/* Analytics Visualizations Row */}
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <div className="rounded-[5px] border border-[#262936] bg-[#111216] p-3">
            <div className="mb-2 flex items-center justify-between">
              <span className="font-zine text-xs uppercase text-[#F4F1EA]">
                <Activity className="mr-1 inline h-3.5 w-3.5 text-[#C8FF2E]" />
                Minute Query vs Threat Pulse ({analytics?.summary.matchedEvents ?? 0} matched)
              </span>
              <Badge variant="magenta">{(analytics?.summary.threatRate ?? 0).toFixed(1)}% threat</Badge>
            </div>
            <SeriesPulseChart points={analytics?.series || []} title="Minute-by-minute DNS queries and threats" />
          </div>

          <div className="rounded-[5px] border border-[#262936] bg-[#111216] p-3">
            <div className="mb-2 flex items-center justify-between">
              <span className="font-zine text-xs uppercase text-[#F4F1EA]">
                Grouped Breakdown by {fGroupBy.toUpperCase()}
              </span>
              <span className="text-[11px] text-[#9E9A8E]">Click row to filter</span>
            </div>
            <RankedBarChart
              items={(analytics?.grouped || []).map((b) => ({
                label: b.key,
                value: b.total,
                subtitle: b.threats > 0 ? `${b.threats} threats` : undefined
              }))}
              emptyMessage="Ingest syslog/DNS traffic to populate dynamic aggregations."
              onSelectItem={(key) => {
                if (fGroupBy === 'domain') setFDomain(fDomain === key ? '' : key);
                if (fGroupBy === 'client') setFClient(fClient === key ? '' : key);
                if (fGroupBy === 'sender') setFSender(fSender === key ? '' : key);
                if (fGroupBy === 'category') setFCategory(fCategory === key ? '' : key);
              }}
            />
          </div>
        </div>

        {/* Categories + TLD + Matched Events Drilldown */}
        <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-3">
          <div className="rounded-[5px] border border-[#262936] bg-[#111216] p-3">
            <div className="mb-2 font-zine text-xs uppercase text-[#F4F1EA]">Threat Categories</div>
            <RankedBarChart
              items={(analytics?.topCategories || []).map((b) => ({ label: b.key, value: b.total }))}
              emptyMessage="No threat categories matched."
              activeLabel={fCategory}
              onSelectItem={(k) => setFCategory(fCategory === k ? '' : k)}
            />
          </div>

          <div className="rounded-[5px] border border-[#262936] bg-[#111216] p-3">
            <div className="mb-2 font-zine text-xs uppercase text-[#F4F1EA]">Top TLDs</div>
            <RankedBarChart
              items={(analytics?.topTlds || []).map((b) => ({
                label: `.${b.key}`,
                value: b.total,
                subtitle: b.threats > 0 ? `${b.threats} threat` : undefined
              }))}
              emptyMessage="No domain TLDs seen yet."
              activeLabel={fTld ? `.${fTld}` : undefined}
              onSelectItem={(label) => {
                const key = label.replace(/^\./, '');
                setFTld(fTld === key ? '' : key);
              }}
            />
          </div>

          <div className="rounded-[5px] border border-[#262936] bg-[#111216] p-3">
            <div className="mb-2 flex items-center justify-between">
              <span className="font-zine text-xs uppercase text-[#F4F1EA]">Latest Matched Events</span>
              <span className="font-mono-tech text-[11px] text-[#9E9A8E]">{analytics?.recentEvents?.length || 0} shown</span>
            </div>
            <div className="max-h-56 space-y-1.5 overflow-y-auto pr-1">
              {!analytics?.recentEvents?.length ? (
                <div className="py-8 text-center text-xs text-[#78746B]">No matching events in buffer.</div>
              ) : (
                analytics.recentEvents.slice(0, 12).map((ev, idx) => (
                  <div
                    key={`${ev.timestamp}-${idx}`}
                    className="flex items-center justify-between gap-2 rounded-[4px] border border-[#222530] bg-[#0D0E12] px-2.5 py-1.5 text-xs"
                  >
                    <div className="min-w-0">
                      <div className="truncate font-mono-tech font-bold text-[#F4F1EA]">{ev.domain || ev.clientIP}</div>
                      <div className="font-mono-tech text-[10px] text-[#9E9A8E]">
                        {ev.clientIP} via {ev.senderIP}
                      </div>
                    </div>
                    {ev.threat ? (
                      <Badge variant="danger">{ev.category || 'THREAT'}</Badge>
                    ) : (
                      <Badge variant="default">OK</Badge>
                    )}
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </Card>

      {/* Threat Intelligence Radar */}
      <section className="grid grid-cols-1 gap-4 lg:grid-cols-3" aria-label="Threat Intelligence Radar">
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <Radar className="h-4 w-4 text-[#9B72F2]" />
              <div>
                <CardTitle>Domain Entropy Radar</CardTitle>
                <CardDescription>DGA and tunnelling candidates: label entropy vs hit volume.</CardDescription>
              </div>
            </div>
            <Badge variant="violet">{(analytics?.anomalies || []).length} flagged</Badge>
          </CardHeader>
          <EntropyScatterChart points={analytics?.anomalies || []} title="Domain entropy versus hit volume" />
        </Card>

        <Card>
          <CardHeader>
            <div>
              <CardTitle>Collective Patterns</CardTitle>
              <CardDescription>Domain labels shared across multiple clients — click to filter.</CardDescription>
            </div>
            <Badge variant="cyan">{patterns.length}</Badge>
          </CardHeader>
          <div className="max-h-64 space-y-1.5 overflow-y-auto pr-1">
            {patterns.length === 0 ? (
              <div className="flex h-44 items-center justify-center rounded-[5px] border-2 border-dashed border-[#2C2F3A] bg-[#0D0E12] px-4 text-center text-xs text-[#9E9A8E]">
                No cross-client patterns yet — needs traffic from two or more clients.
              </div>
            ) : (
              patterns.map((p) => (
                <button
                  key={`${p.patternType}-${p.domain}`}
                  type="button"
                  onClick={() => setFDomain(fDomain === p.domain ? '' : p.domain)}
                  className={`w-full rounded-[4px] border px-2.5 py-1.5 text-left transition-colors cursor-pointer ${
                    fDomain === p.domain
                      ? 'border-[#C8FF2E] bg-[#1B1E14]'
                      : 'border-[#222530] bg-[#0D0E12] hover:border-[#323644]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-mono-tech text-xs font-bold text-[#F4F1EA]">{p.domain}</span>
                    <span className="shrink-0 font-mono-tech text-[10px] text-[#9E9A8E]">{p.hits.toLocaleString()} hits</span>
                  </div>
                  <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[10px] text-[#9E9A8E]">
                    <Badge variant={p.threat ? 'danger' : 'default'}>{p.patternType}</Badge>
                    <span>{p.clientCount} clients</span>
                    <span>· entropy {p.entropy.toFixed(2)}</span>
                    {p.category && <span>· {p.category}</span>}
                  </div>
                </button>
              ))
            )}
          </div>
        </Card>

        <Card>
          <CardHeader>
            <div>
              <CardTitle>Client ASN Origins</CardTitle>
              <CardDescription>Query volume by originating ASN; unmapped rows need a MaxMind refresh.</CardDescription>
            </div>
            <Badge variant={asnData && asnData.unmappedCount > 0 ? 'danger' : 'ok'}>
              {asnData ? `${asnData.mappedCount} mapped · ${asnData.unmappedCount} unmapped` : '--'}
            </Badge>
          </CardHeader>
          <RankedBarChart
            items={(asnData?.asns || []).map((a) => ({
              label: a.asn ? `AS${a.asn} · ${a.org || a.countryCode || 'unknown'}` : `${a.ip} (unmapped)`,
              value: a.queries,
              subtitle: a.threats > 0 ? `${a.threats} threats` : undefined
            }))}
            emptyMessage="No client ASN telemetry yet."
          />
        </Card>
      </section>

      {/* Operations: Senders + Blocklist / Rules */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <div>
              <CardTitle>Syslog Senders (SQLite)</CardTitle>
              <CardDescription>Auto-discovered and manually configured forwarders.</CardDescription>
            </div>
            <Badge variant="cyan">{senders.length} hosts</Badge>
          </CardHeader>
          <TableWrap>
            <Table>
              <TableHead>
                <TableRow>
                  <TableHeaderCell>Host / IP</TableHeaderCell>
                  <TableHeaderCell>Status</TableHeaderCell>
                  <TableHeaderCell className="text-right">Queries</TableHeaderCell>
                  <TableHeaderCell className="text-right">Actions</TableHeaderCell>
                </TableRow>
              </TableHead>
              <tbody>
                {senders.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={4} className="py-6 text-center text-[#9E9A8E]">
                      No syslog senders registered yet.
                    </TableCell>
                  </TableRow>
                ) : (
                  senders.map((s) => (
                    <TableRow key={s.senderIP}>
                      <TableCell>
                        <div className="font-bold text-[#F4F1EA]">{s.hostname || s.senderIP}</div>
                        <div className="font-mono-tech text-[11px] text-[#9E9A8E]">
                          {s.senderIP} {s.location ? `· ${s.location}` : ''}
                        </div>
                      </TableCell>
                      <TableCell>
                        <Badge variant={s.isOnline ? 'ok' : s.permit ? 'default' : 'danger'}>
                          {s.isOnline ? 'LIVE' : s.permit ? 'IDLE' : 'DENIED'}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-right font-mono-tech font-bold">
                        {(s.totalQueries ?? 0).toLocaleString()}
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="inline-flex gap-1">
                          <Button type="button" size="sm" variant="outline" onClick={() => onEditSender(s)}>
                            Edit
                          </Button>
                          <Button type="button" size="sm" variant="outline" onClick={() => void togglePermit(s.senderIP, s.permit)}>
                            {s.permit ? 'Deny' : 'Permit'}
                          </Button>
                          <Button
                            type="button"
                            size="icon"
                            variant="destructive"
                            aria-label={`Delete sender ${s.senderIP}`}
                            onClick={() => void deleteSender(s.senderIP)}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </tbody>
            </Table>
          </TableWrap>
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-[#FF2E88]" />
              <div>
                <CardTitle>Blocklists, Domain Rules &amp; Ignore List</CardTitle>
                <CardDescription>Search loaded IP/CIDR feeds in RAM; manage rules in SQLite.</CardDescription>
              </div>
            </div>
            <Button type="button" size="sm" variant="outline" onClick={() => void reloadBlocklists()}>
              <RefreshCw className="h-3.5 w-3.5" /> Reload
            </Button>
          </CardHeader>

          <CardContent className="space-y-4">
            <div className="flex flex-wrap gap-1.5">
              {Object.entries(blockSummary).map(([k, v]) => (
                <Badge key={k} variant="violet" className="font-mono-tech">
                  {k}: {v.toLocaleString()}
                </Badge>
              ))}
            </div>

            {/* Search loaded blocklists */}
            <form className="flex gap-2" onSubmit={(e) => void searchBlocklists(e)}>
              <Input
                value={blQuery}
                onChange={(e) => setBlQuery(e.target.value)}
                placeholder="Search IP or CIDR in blocklist cache..."
                aria-label="Search blocklist IP or CIDR"
              />
              <Button type="submit" size="sm" variant="default">
                <Search className="h-3.5 w-3.5" /> Find
              </Button>
            </form>

            {blockSearchHits.length > 0 && (
              <div className="max-h-32 overflow-y-auto rounded-[5px] border border-[#2C2F3A] bg-[#0B0B0D] p-2 font-mono-tech text-xs">
                {blockSearchHits.map((e, i) => (
                  <div key={`${e.ip}-${i}`} className="flex justify-between py-0.5">
                    <span>{e.ip}</span>
                    <Badge variant="danger">{e.category}</Badge>
                  </div>
                ))}
              </div>
            )}

            {/* SQLite Custom Domain Threat Rules */}
            <div>
              <div className="mb-1.5 text-[11px] font-bold uppercase text-[#9E9A8E]">Domain Threat Rules (SQLite)</div>
              <form className="flex gap-2" onSubmit={(e) => void addDomainRule(e)}>
                <Input
                  value={ruleDomain}
                  onChange={(e) => setRuleDomain(e.target.value)}
                  placeholder="evil-domain.tld"
                  aria-label="Threat domain pattern"
                />
                <Select value={ruleCat} onChange={(e) => setRuleCat(e.target.value)} aria-label="Rule category" className="w-40">
                  <option value="Malware">Malware</option>
                  <option value="Phishing">Phishing</option>
                  <option value="Botnet/Spam">Botnet/Spam</option>
                  <option value="C2">C2</option>
                </Select>
                <Button type="submit" size="sm" variant="chaos">
                  <Plus className="h-3.5 w-3.5" /> Add
                </Button>
              </form>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {domainRules.map((r) => (
                  <span key={r.domain} className="inline-flex items-center gap-1.5 rounded-[4px] border border-[#FF4785]/60 bg-[#25111B] px-2 py-0.5 text-xs">
                    <span className="font-mono-tech font-bold text-[#FFD0E0]">{r.domain}</span>
                    <span className="text-[10px] text-[#FF4785]">{r.category}</span>
                    <button
                      type="button"
                      className="text-[#9E9A8E] hover:text-white cursor-pointer"
                      aria-label={`Delete rule ${r.domain}`}
                      onClick={() => void deleteDomainRule(r.domain)}
                    >
                      ×
                    </button>
                  </span>
                ))}
              </div>
            </div>

            {/* Ignored Domains */}
            <div>
              <div className="mb-1.5 text-[11px] font-bold uppercase text-[#9E9A8E]">Ignored / Whitelisted Domains</div>
              <form className="flex gap-2" onSubmit={(e) => void addIgnored(e)}>
                <Input
                  value={newIgnore}
                  onChange={(e) => setNewIgnore(e.target.value)}
                  placeholder="corp.internal"
                  aria-label="Domain to ignore"
                />
                <Button type="submit" size="sm" variant="outline">Ignore</Button>
              </form>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {ignoredDomains.map((d) => (
                  <span key={d} className="inline-flex items-center gap-1 rounded-[4px] border border-[#323644] bg-[#161820] px-2 py-0.5 font-mono-tech text-xs">
                    {d}
                    <button
                      type="button"
                      className="text-[#9E9A8E] hover:text-[#FF4785] cursor-pointer"
                      aria-label={`Remove ignored domain ${d}`}
                      onClick={() => void deleteIgnored(d)}
                    >
                      ×
                    </button>
                  </span>
                ))}
              </div>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Webhooks Config */}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <Webhook className="h-4 w-4 text-[#C8FF2E]" />
            <div>
              <CardTitle>Alert Webhooks (SQLite)</CardTitle>
              <CardDescription>Dispatch notifications on threat detection or traffic spikes.</CardDescription>
            </div>
          </div>
          <Badge variant="default">{webhooks.length} rules</Badge>
        </CardHeader>

        <form className="mb-3 grid grid-cols-1 gap-2 sm:grid-cols-3" onSubmit={(e) => void createWebhook(e)}>
          <Input value={whName} onChange={(e) => setWhName(e.target.value)} placeholder="Webhook name (e.g. SOC Alert)" aria-label="Webhook name" />
          <Input value={whUrl} onChange={(e) => setWhUrl(e.target.value)} placeholder="https://hooks.example.com/dpi" aria-label="Webhook endpoint URL" />
          <Button type="submit" variant="default">
            <Plus className="h-3.5 w-3.5" /> Add URL Webhook
          </Button>
        </form>

        <div className="space-y-2">
          {webhooks.length === 0 ? (
            <div className="py-4 text-center text-xs text-[#9E9A8E]">No webhooks configured.</div>
          ) : (
            webhooks.map((w) => (
              <div key={w.id} className="flex flex-wrap items-center justify-between gap-2 rounded-[5px] border border-[#282B36] bg-[#0D0E12] px-3 py-2">
                <div>
                  <span className="font-bold text-[#F4F1EA]">{w.name}</span>{' '}
                  <Badge variant={w.enabled ? 'ok' : 'default'}>{w.enabled ? 'ACTIVE' : 'PAUSED'}</Badge>
                  <div className="font-mono-tech text-[11px] text-[#9E9A8E]">
                    {w.type.toUpperCase()} · cooldown {Math.round((w.cooldownMs || 60000) / 1000)}s
                  </div>
                </div>
                <div className="flex gap-1.5">
                  <Button type="button" size="sm" variant="outline" onClick={() => void toggleWebhook(w.id)}>
                    {w.enabled ? 'Pause' : 'Enable'}
                  </Button>
                  <Button type="button" size="sm" variant="outline" onClick={() => void testWebhook(w.id)}>
                    <Play className="h-3 w-3" /> Test
                  </Button>
                  <Button type="button" size="icon" variant="destructive" aria-label={`Delete webhook ${w.name}`} onClick={() => void deleteWebhook(w.id)}>
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </div>
              </div>
            ))
          )}
        </div>
      </Card>
    </div>
  );
}
