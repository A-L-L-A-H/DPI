import { useCallback, useEffect, useState } from 'react';
import { Activity, Crosshair, GlobeLock, Plus, Radio, RefreshCw, Shield, Trash2, Zap } from 'lucide-react';
import { apiJson, getBgpAuthHeader, type SenderHost } from '@/api';
import { BgpTab } from '@/components/BgpTab';
import { LogixyTab } from '@/components/LogixyTab';
import { NetflowTab } from '@/components/NetflowTab';
import { OverviewTab } from '@/components/OverviewTab';
import { WarMapTab } from '@/components/WarMapTab';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Switch } from '@/components/ui/switch';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';

type ServiceID = 'syslog' | 'netflow' | 'bgp' | 'logixy';
type DotState = 'idle' | 'ok' | 'warn' | 'err';

const DOT_STYLE: Record<DotState, string> = {
  idle: 'bg-[#5A5E6E]',
  ok: 'bg-[#64A620] shadow-[0_0_8px_#64A620]',
  warn: 'bg-[#E08524] shadow-[0_0_8px_#E08524]',
  err: 'bg-[#FF4785] shadow-[0_0_8px_#FF4785]'
};

export function App() {
  const [tab, setTab] = useState<'overview' | 'warmap' | 'netflow' | 'bgp' | 'logixy'>('overview');
  const [refreshToken, setRefreshToken] = useState(0);
  const [dots, setDots] = useState<Record<ServiceID, DotState>>({
    syslog: 'idle',
    netflow: 'idle',
    bgp: 'idle',
    logixy: 'idle'
  });
  const [toast, setToast] = useState<{ msg: string; kind: 'ok' | 'err' } | null>(null);
  const [senderModalOpen, setSenderModalOpen] = useState(false);
  const [editingSenderIP, setEditingSenderIP] = useState<string | null>(null);
  const [fSenderIP, setFSenderIP] = useState('');
  const [fHostname, setFHostname] = useState('');
  const [fDescription, setFDescription] = useState('');
  const [fLocation, setFLocation] = useState('');
  const [fPermit, setFPermit] = useState(true);

  const notify = useCallback((msg: string, kind: 'ok' | 'err' = 'ok') => {
    setToast({ msg, kind });
  }, []);

  useEffect(() => {
    if (!toast) return;
    const t = window.setTimeout(() => setToast(null), 2800);
    return () => window.clearTimeout(t);
  }, [toast]);

  const setServiceDot = useCallback((id: ServiceID, state: 'ok' | 'warn' | 'err') => {
    setDots((prev) => (prev[id] === state ? prev : { ...prev, [id]: state }));
  }, []);

  // Probe all engines in background on load so status pills stay truthful across tabs
  useEffect(() => {
    const probe = async () => {
      await Promise.all([
        fetch('/health').then((r) => setServiceDot('syslog', r.ok ? 'ok' : 'err')).catch(() => setServiceDot('syslog', 'err')),
        fetch('/api/netflow/stats?limit=1').then((r) => setServiceDot('netflow', r.ok ? 'ok' : 'err')).catch(() => setServiceDot('netflow', 'err')),
        fetch('/api/bgp/status', { headers: getBgpAuthHeader() })
          .then((r) => setServiceDot('bgp', r.ok ? 'ok' : r.status === 401 ? 'warn' : 'err'))
          .catch(() => setServiceDot('bgp', 'err')),
        fetch('/api/logixy/health').then((r) => setServiceDot('logixy', r.ok ? 'ok' : 'err')).catch(() => setServiceDot('logixy', 'err'))
      ]);
    };
    void probe();
    const id = window.setInterval(() => void probe(), 15000);
    return () => window.clearInterval(id);
  }, [refreshToken, setServiceDot]);

  function openSenderModal(s?: SenderHost) {
    setEditingSenderIP(s ? s.senderIP : null);
    setFSenderIP(s?.senderIP || '');
    setFHostname(s?.hostname || '');
    setFDescription(s?.description || '');
    setFLocation(s?.location || '');
    setFPermit(s ? s.permit !== false : true);
    setSenderModalOpen(true);
  }

  async function saveSender(e: React.FormEvent) {
    e.preventDefault();
    const payload = {
      senderIP: fSenderIP.trim(),
      hostname: fHostname.trim(),
      description: fDescription.trim(),
      location: fLocation.trim(),
      permit: fPermit
    };
    const url = editingSenderIP ? `/api/v1/senders/hosts/${encodeURIComponent(editingSenderIP)}` : '/api/v1/senders/hosts';
    const method = editingSenderIP ? 'PATCH' : 'POST';
    try {
      await apiJson(url, {
        method,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      setSenderModalOpen(false);
      notify('Sender saved to SQLite');
      setRefreshToken((n) => n + 1);
    } catch {
      notify('Failed to save sender', 'err');
    }
  }

  async function clearCache() {
    try {
      await apiJson('/api/v1/redis/clear', { method: 'POST' });
      notify('Live RAM cache cleared (SQLite configs preserved)');
      setRefreshToken((n) => n + 1);
    } catch {
      notify('Failed to clear cache', 'err');
    }
  }

  return (
    <>
      <a href="#mainContent" className="skip-link">Skip to main content</a>
      <div className="mx-auto max-w-[1440px] px-4 py-5">
        {/* Chaos Gen-Z Brutalist Zine Header */}
        <header className="xerox-stripe mb-5 flex flex-wrap items-center justify-between gap-4 rounded-[6px] border-2 border-[#C8FF2E] bg-[#111216] p-4 shadow-[6px_6px_0_#FF2E88]">
          <div className="flex items-center gap-3.5">
            <div
              className="sticker-tilt grid h-11 w-11 shrink-0 place-items-center rounded-[6px] border-2 border-[#0B0B0D] bg-[#C8FF2E] text-[#0B0B0D] shadow-[3px_3px_0_#FF2E88]"
              aria-hidden="true"
            >
              <Shield className="h-6 w-6 stroke-[2.5]" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="font-zine text-xl uppercase tracking-tight text-[#F4F1EA] sm:text-2xl">
                  DPI // CHAOS CONTROL
                </h1>
                <span className="sticker-tilt-r rounded-[4px] border-2 border-[#0B0B0D] bg-[#FF2E88] px-2 py-0.5 text-[10px] font-black uppercase tracking-widest text-white">
                  4-ENGINE PURE GO
                </span>
              </div>
              <p className="text-xs text-[#9E9A8E]">
                Unified Telemetry &amp; Mitigation Hub — Syslog DPI · NetFlow · GoBGP RTBH · Logixy
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2" aria-label="Engine health status">
            {(
              [
                ['syslog', 'Syslog :3000'],
                ['netflow', 'NetFlow :8080'],
                ['bgp', 'BGP :8082'],
                ['logixy', 'Logixy :3001']
              ] as const
            ).map(([id, label]) => (
              <span
                key={id}
                className="inline-flex items-center gap-2 rounded-[5px] border-2 border-[#2D303C] bg-[#0B0B0D] px-2.5 py-1 font-mono-tech text-[11px] font-bold text-[#F4F1EA]"
              >
                <span className={`h-2.5 w-2.5 rounded-full ${DOT_STYLE[dots[id]]}`} />
                {label}
              </span>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <Button type="button" variant="outline" size="sm" onClick={() => setRefreshToken((n) => n + 1)}>
              <RefreshCw className="h-3.5 w-3.5" /> Refresh
            </Button>
            <Button type="button" variant="destructive" size="sm" onClick={() => void clearCache()}>
              <Trash2 className="h-3.5 w-3.5" /> Clear RAM
            </Button>
            <Button type="button" variant="default" size="sm" onClick={() => openSenderModal()}>
              <Plus className="h-3.5 w-3.5" /> Add Sender
            </Button>
          </div>
        </header>

        <Tabs value={tab} onValueChange={(v) => setTab(v as typeof tab)}>
          <TabsList aria-label="Control plane engines">
            <TabsTrigger value="overview">
              <Activity className="h-3.5 w-3.5" /> DPI &amp; Analytics
            </TabsTrigger>
            <TabsTrigger value="warmap">
              <Crosshair className="h-3.5 w-3.5" /> Cyber War Map
            </TabsTrigger>
            <TabsTrigger value="netflow">
              <Zap className="h-3.5 w-3.5" /> NetFlow Pulse
            </TabsTrigger>
            <TabsTrigger value="bgp">
              <GlobeLock className="h-3.5 w-3.5" /> BGP RTBH
            </TabsTrigger>
            <TabsTrigger value="logixy">
              <Radio className="h-3.5 w-3.5" /> Logixy Stream
            </TabsTrigger>
          </TabsList>

          <main id="mainContent">
            <TabsContent value="overview">
              <OverviewTab
                refreshToken={refreshToken}
                onNotify={notify}
                onServiceDot={setServiceDot}
                onEditSender={(s) => openSenderModal(s)}
              />
            </TabsContent>
            <TabsContent value="warmap">
              <WarMapTab refreshToken={refreshToken} onNotify={notify} />
            </TabsContent>
            <TabsContent value="netflow">
              <NetflowTab onNotify={notify} onServiceDot={setServiceDot} />
            </TabsContent>
            <TabsContent value="bgp">
              <BgpTab onNotify={notify} onServiceDot={setServiceDot} />
            </TabsContent>
            <TabsContent value="logixy">
              <LogixyTab onNotify={notify} onServiceDot={setServiceDot} />
            </TabsContent>
          </main>
        </Tabs>
      </div>

      {/* Radix / shadcn Sender Modal */}
      <Dialog open={senderModalOpen} onOpenChange={setSenderModalOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{editingSenderIP ? 'Edit Syslog Sender' : 'Add Syslog Sender'}</DialogTitle>
            <DialogDescription>Persisted cleanly in SQLite (dpi.db).</DialogDescription>
          </DialogHeader>

          <form className="space-y-3" onSubmit={(e) => void saveSender(e)}>
            <div>
              <label htmlFor="fSenderIP" className="mb-1 block text-xs font-bold uppercase text-[#9E9A8E]">Sender IP</label>
              <Input
                id="fSenderIP"
                value={fSenderIP}
                disabled={!!editingSenderIP}
                onChange={(e) => setFSenderIP(e.target.value)}
                placeholder="10.10.10.5"
                required
              />
            </div>
            <div>
              <label htmlFor="fHostname" className="mb-1 block text-xs font-bold uppercase text-[#9E9A8E]">Hostname</label>
              <Input
                id="fHostname"
                value={fHostname}
                onChange={(e) => setFHostname(e.target.value)}
                placeholder="core-dns-01"
                required
              />
            </div>
            <div>
              <label htmlFor="fDescription" className="mb-1 block text-xs font-bold uppercase text-[#9E9A8E]">Description</label>
              <Input
                id="fDescription"
                value={fDescription}
                onChange={(e) => setFDescription(e.target.value)}
                placeholder="Core DNS forwarder"
              />
            </div>
            <div>
              <label htmlFor="fLocation" className="mb-1 block text-xs font-bold uppercase text-[#9E9A8E]">Location</label>
              <Input
                id="fLocation"
                value={fLocation}
                onChange={(e) => setFLocation(e.target.value)}
                placeholder="DC-JKT-1"
              />
            </div>

            <div className="flex items-center justify-between rounded-[5px] border-2 border-[#2D303C] bg-[#0B0B0D] px-3 py-2">
              <label htmlFor="fPermitSwitch" className="text-xs font-bold uppercase text-[#F4F1EA]">
                Permit sender traffic
              </label>
              <Switch id="fPermitSwitch" checked={fPermit} onCheckedChange={setFPermit} />
            </div>

            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setSenderModalOpen(false)}>Cancel</Button>
              <Button type="submit" variant="default">Save Sender</Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {toast && (
        <div
          role="status"
          aria-live="polite"
          className={`fixed bottom-4 right-4 z-50 rounded-[5px] border-2 px-4 py-2.5 text-xs font-extrabold uppercase tracking-wider shadow-[4px_4px_0_#0B0B0D] ${
            toast.kind === 'err'
              ? 'border-[#FF2E88] bg-[#2B121C] text-[#FFD0E0]'
              : 'border-[#0B0B0D] bg-[#C8FF2E] text-[#0B0B0D]'
          }`}
        >
          {toast.msg}
        </div>
      )}
    </>
  );
}
