import { useCallback, useEffect, useState } from 'react';
import { GlobeLock, Plus, RefreshCw, Trash2 } from 'lucide-react';
import { apiJson, type BgpPeer, type BgpRoute, type BgpStatus } from '@/api';
import { RankedBarChart } from '@/components/charts/RankedBarChart';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Table, TableCell, TableHead, TableHeaderCell, TableRow, TableWrap } from '@/components/ui/table';

interface BgpTabProps {
  onNotify: (msg: string, kind?: 'ok' | 'err') => void;
  onServiceDot: (svc: 'syslog' | 'netflow' | 'bgp' | 'logixy', state: 'ok' | 'warn' | 'err') => void;
}

export function BgpTab({ onNotify, onServiceDot }: BgpTabProps) {
  const [status, setStatus] = useState<BgpStatus | null>(null);
  const [routes, setRoutes] = useState<BgpRoute[]>([]);
  const [peers, setPeers] = useState<BgpPeer[]>([]);
  const [prefix, setPrefix] = useState('');
  const [duration, setDuration] = useState('60');
  const [routeSearch, setRouteSearch] = useState('');
  const [authUser, setAuthUser] = useState(() => localStorage.getItem('dpi_bgp_user') || 'admin');
  const [authPass, setAuthPass] = useState(() => localStorage.getItem('dpi_bgp_pass') || '');
  const [authNotice, setAuthNotice] = useState<string | null>(null);

  const authHeaders = useCallback((): Record<string, string> => {
    if (!authPass) return {};
    return { Authorization: 'Basic ' + btoa(`${authUser}:${authPass}`) };
  }, [authPass, authUser]);

  const load = useCallback(async () => {
    try {
      const headers = authHeaders();
      const res = await fetch('/api/bgp/status', { headers });
      if (res.status === 401) {
        onServiceDot('bgp', 'warn');
        setAuthNotice('BGP RTBH requires HTTP Basic credentials. Unlock below.');
        return;
      }
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const st = (await res.json()) as BgpStatus;
      setAuthNotice(null);
      onServiceDot('bgp', 'ok');
      setStatus(st);

      const [rRes, pRes] = await Promise.all([
        apiJson<BgpRoute[] | { routes?: BgpRoute[] }>('/api/bgp/routes', { headers }).catch(() => []),
        apiJson<BgpPeer[] | { peers?: BgpPeer[] }>('/api/bgp/peers', { headers }).catch(() => [])
      ]);
      setRoutes(Array.isArray(rRes) ? rRes : rRes.routes || []);
      setPeers(Array.isArray(pRes) ? pRes : pRes.peers || []);
    } catch {
      onServiceDot('bgp', 'err');
      setAuthNotice('bgp-rtbh (:8082) unreachable through /api/bgp/* proxy.');
    }
  }, [authHeaders, onServiceDot]);

  useEffect(() => {
    void load();
    const id = window.setInterval(() => void load(), 6000);
    return () => window.clearInterval(id);
  }, [load]);

  function saveCreds(e: React.FormEvent) {
    e.preventDefault();
    localStorage.setItem('dpi_bgp_user', authUser.trim());
    localStorage.setItem('dpi_bgp_pass', authPass);
    void load();
  }

  async function announcePrefix(e: React.FormEvent) {
    e.preventDefault();
    if (!prefix.trim()) return;
    try {
      const res = await fetch('/api/bgp/routes', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders() },
        body: JSON.stringify({ prefix: prefix.trim(), duration: Number(duration) || 60 })
      });
      if (!res.ok) {
        const msg = await res.text().catch(() => '');
        throw new Error(msg || `HTTP ${res.status}`);
      }
      setPrefix('');
      onNotify(`Announced blackhole ${prefix.trim()}`);
      void load();
    } catch (err) {
      onNotify(`Failed to announce route: ${(err as Error).message}`, 'err');
    }
  }

  async function withdrawRoute(pfx: string) {
    try {
      const res = await fetch(`/api/bgp/routes?prefix=${encodeURIComponent(pfx)}`, {
        method: 'DELETE',
        headers: authHeaders()
      });
      if (!res.ok) {
        const msg = await res.text().catch(() => '');
        throw new Error(msg || `HTTP ${res.status}`);
      }
      onNotify(`Withdrew ${pfx}`);
      void load();
    } catch (err) {
      onNotify(`Failed to withdraw route: ${(err as Error).message}`, 'err');
    }
  }

  async function syncFeeds() {
    await load();
    onNotify('Refreshed BGP RTBH state');
  }

  const routeSourceCounts = routes.reduce<Record<string, number>>((acc, r) => {
    const key = r.source || 'static';
    acc[key] = (acc[key] || 0) + 1;
    return acc;
  }, {});

  const filteredRoutes = routes.filter((r) => {
    if (!routeSearch.trim()) return true;
    const q = routeSearch.trim().toLowerCase();
    return r.prefix.toLowerCase().includes(q) || String(r.source || '').toLowerCase().includes(q);
  });

  return (
    <div className="space-y-5">
      {authNotice && (
        <Card className="grunge-card-pink">
          <div className="mb-1 text-xs font-bold text-[#FFD0E0]">{authNotice}</div>
          <div className="mb-2 font-mono-tech text-[11px] text-[#9E9A8E]">
            Default local credentials: <span className="text-[#C8FF2E]">admin</span> / <span className="text-[#C8FF2E]">admin</span> (override via <span className="text-[#F4F1EA]">AUTH_USER</span> / <span className="text-[#F4F1EA]">AUTH_PASSWORD</span>)
          </div>
          <form className="flex flex-wrap items-center gap-2" onSubmit={saveCreds}>
            <Input value={authUser} onChange={(e) => setAuthUser(e.target.value)} placeholder="BGP user" className="w-40" aria-label="BGP Basic Auth username" />
            <Input type="password" value={authPass} onChange={(e) => setAuthPass(e.target.value)} placeholder="Password" className="w-48" aria-label="BGP Basic Auth password" />
            <Button type="submit" variant="default">Unlock BGP</Button>
          </form>
        </Card>
      )}

      {/* KPI Row */}
      <section className="grid grid-cols-2 gap-3 lg:grid-cols-4" aria-label="BGP RTBH Key Metrics">
        <Card className="grunge-card-lime">
          <div className="text-[11px] font-bold uppercase text-[#9E9A8E]">Local AS</div>
          <div className="mt-1 font-mono-tech text-2xl font-extrabold text-[#C8FF2E]">{status ? `AS${status.local_as}` : '--'}</div>
          <div className="mt-1 font-mono-tech text-[11px] text-[#9E9A8E]">Router {status?.router_id || '--'}</div>
        </Card>

        <Card>
          <div className="text-[11px] font-bold uppercase text-[#9E9A8E]">BGP Peers</div>
          <div className="mt-1 font-mono-tech text-2xl font-extrabold text-[#16AEC7]">
            {status ? `${status.connected_peers}/${status.peer_count}` : '--'}
          </div>
          <div className="mt-1 text-[11px] text-[#9E9A8E]">SQLite config store (bgp.db)</div>
        </Card>

        <Card className="grunge-card-pink">
          <div className="text-[11px] font-bold uppercase text-[#9E9A8E]">Active RTBH Prefixes</div>
          <div className="mt-1 font-mono-tech text-2xl font-extrabold text-[#FF4785]">{routes.length.toLocaleString()}</div>
          <div className="mt-1 text-[11px] text-[#9E9A8E]">Blackholed prefixes</div>
        </Card>

        <Card>
          <div className="text-[11px] font-bold uppercase text-[#9E9A8E]">State Sync</div>
          <div className="mt-2">
            <Button type="button" variant="default" size="sm" onClick={() => void syncFeeds()}>
              <RefreshCw className="h-3.5 w-3.5" /> Refresh BGP State
            </Button>
          </div>
        </Card>
      </section>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <GlobeLock className="h-4 w-4 text-[#C8FF2E]" />
              <div>
                <CardTitle>Announce Blackhole Route &amp; Source Mix</CardTitle>
                <CardDescription>Inject IPv4/CIDR blackhole prefixes into GoBGP.</CardDescription>
              </div>
            </div>
          </CardHeader>

          <form className="mb-4 flex flex-wrap gap-2" onSubmit={(e) => void announcePrefix(e)}>
            <Input
              value={prefix}
              onChange={(e) => setPrefix(e.target.value)}
              placeholder="203.0.113.5/32"
              aria-label="Prefix CIDR to announce"
              className="flex-1 min-w-44"
            />
            <Input
              type="number"
              min={1}
              value={duration}
              onChange={(e) => setDuration(e.target.value)}
              placeholder="Min"
              aria-label="Duration minutes"
              className="w-24"
            />
            <Button type="submit" variant="chaos">
              <Plus className="h-3.5 w-3.5" /> Announce
            </Button>
          </form>

          <RankedBarChart
            items={Object.entries(routeSourceCounts).map(([label, value]) => ({ label, value }))}
            emptyMessage="No BGP blackhole routes currently active."
          />
        </Card>

        <Card>
          <CardHeader>
            <div>
              <CardTitle>BGP Peers</CardTitle>
              <CardDescription>Configured peer sessions stored in bgp.db.</CardDescription>
            </div>
            <Badge variant="cyan">{peers.length} peers</Badge>
          </CardHeader>

          <TableWrap>
            <Table>
              <TableHead>
                <TableRow>
                  <TableHeaderCell>Peer / Tenant</TableHeaderCell>
                  <TableHeaderCell>AS</TableHeaderCell>
                  <TableHeaderCell>State</TableHeaderCell>
                  <TableHeaderCell className="text-right">Uptime</TableHeaderCell>
                </TableRow>
              </TableHead>
              <tbody>
                {peers.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={4} className="py-6 text-center text-[#9E9A8E]">No peers configured.</TableCell>
                  </TableRow>
                ) : (
                  peers.map((p) => (
                    <TableRow key={p.address}>
                      <TableCell>
                        <div className="font-mono-tech font-bold">{p.address}</div>
                        {p.tenant_name && <div className="text-[11px] text-[#9E9A8E]">{p.tenant_name}</div>}
                      </TableCell>
                      <TableCell className="font-mono-tech">AS{p.asn}</TableCell>
                      <TableCell>
                        <Badge variant={p.connected ? 'ok' : 'danger'}>{p.session_state || (p.connected ? 'ESTABLISHED' : 'DOWN')}</Badge>
                      </TableCell>
                      <TableCell className="text-right font-mono-tech text-[#9E9A8E]">{p.stats?.uptime || '--'}</TableCell>
                    </TableRow>
                  ))
                )}
              </tbody>
            </Table>
          </TableWrap>
        </Card>
      </div>

      {/* Active Routes Table */}
      <Card>
        <CardHeader>
          <div>
            <CardTitle>Active RTBH Routes</CardTitle>
            <CardDescription>Search announced prefixes or withdraw entries manually.</CardDescription>
          </div>
          <Input
            value={routeSearch}
            onChange={(e) => setRouteSearch(e.target.value)}
            placeholder="Filter prefix or source..."
            aria-label="Filter BGP routes"
            className="w-60"
          />
        </CardHeader>

        <TableWrap className="max-h-80 overflow-y-auto">
          <Table>
            <TableHead>
              <TableRow>
                <TableHeaderCell>Prefix</TableHeaderCell>
                <TableHeaderCell>Source</TableHeaderCell>
                <TableHeaderCell>Expires</TableHeaderCell>
                <TableHeaderCell className="text-right">Action</TableHeaderCell>
              </TableRow>
            </TableHead>
            <tbody>
              {filteredRoutes.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={4} className="py-6 text-center text-[#9E9A8E]">No routes matching filter.</TableCell>
                </TableRow>
              ) : (
                filteredRoutes.slice(0, 100).map((r) => (
                  <TableRow key={r.prefix}>
                    <TableCell className="font-mono-tech font-bold">{r.prefix}</TableCell>
                    <TableCell><Badge variant="violet">{r.source || 'static'}</Badge></TableCell>
                    <TableCell className="font-mono-tech text-[#9E9A8E]">{r.expires_at ? new Date(r.expires_at).toLocaleString() : 'permanent'}</TableCell>
                    <TableCell className="text-right">
                      <Button type="button" size="sm" variant="destructive" onClick={() => void withdrawRoute(r.prefix)}>
                        <Trash2 className="h-3.5 w-3.5" /> Withdraw
                      </Button>
                    </TableCell>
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
