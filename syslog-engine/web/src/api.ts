export interface ThreatCategory {
  category: string;
  count: number;
  percent: number;
}

export interface ThreatClient {
  srcIP: string;
  total: number;
  threats?: Array<{ category: string; count: number }>;
}

export interface StatsResponse {
  overview: {
    uptime: { seconds: number };
    totalQueries: number;
    totalThreatenedQueries: number;
    threatRate: number;
    activeSenders: number;
    totalSenders: number;
    clientsWithThreats: number;
  };
  queryRate: {
    averageQps: number;
    realtimeQpm: number;
    peakQpm: number;
  };
  threats: {
    totalEvents: number;
    byCategory: ThreatCategory[] | null;
    topClients: ThreatClient[] | null;
  };
  diversity?: { uniqueDomains: number };
  system?: {
    process?: {
      heapUsed?: { bytes: number; formatted: string };
    };
  };
}

export interface StorageSummary {
  backend: string;
  tables?: Record<string, number>;
}

export interface AnalyticsQuery {
  window?: string;
  sender?: string;
  category?: string;
  client?: string;
  domain?: string;
  tld?: string;
  threatOnly?: boolean;
  groupBy?: string;
  limit?: number;
}

export interface AnalyticsBucket {
  key: string;
  total: number;
  threats: number;
  benign: number;
}

export interface SeriesPoint {
  bucket: string;
  total: number;
  threats: number;
  benign: number;
}

export interface DNSEventRecord {
  senderIP: string;
  clientIP: string;
  domain: string;
  category?: string;
  threat: boolean;
  timestamp: string;
}

export interface DomainAnomaly {
  domain: string;
  label: string;
  length: number;
  entropy: number;
  hits: number;
  threats: number;
  reason: string;
  anomalyScore: number;
}

export interface CollectivePattern {
  domain: string;
  patternType: string;
  category?: string;
  hits: number;
  clientCount: number;
  clients: string[];
  entropy: number;
  threat: boolean;
}

export interface CollectivePatternsResponse {
  total: number;
  patterns: CollectivePattern[];
}

export interface ASNInsight {
  ip: string;
  asn: number;
  org: string;
  countryCode: string;
  countryName: string;
  queries: number;
  threats: number;
  mapped: boolean;
}

export interface UnmappedASNsResponse {
  total: number;
  unmappedCount: number;
  mappedCount: number;
  asns: ASNInsight[];
}

export interface AnalyticsResponse {
  summary: {
    window: string;
    groupBy: string;
    matchedEvents: number;
    threatEvents: number;
    uniqueDomains: number;
    uniqueClients: number;
    threatRate: number;
  };
  series: SeriesPoint[];
  grouped: AnalyticsBucket[];
  topCategories: AnalyticsBucket[];
  topDomains: AnalyticsBucket[];
  topTlds: AnalyticsBucket[];
  topClients: AnalyticsBucket[];
  topSenders: AnalyticsBucket[];
  anomalies?: DomainAnomaly[];
  recentEvents: DNSEventRecord[];
}

export interface SavedFilter {
  id: string;
  name: string;
  engine: string;
  query: AnalyticsQuery;
  createdAt: string;
}

export interface DomainRule {
  domain: string;
  category: string;
  type: string;
  updatedAt?: string;
}

export interface BlocklistEntry {
  ip: string;
  category: string;
  source: string;
}

export interface SenderHost {
  senderIP: string;
  hostname: string;
  description?: string;
  location?: string;
  permit: boolean;
  isAutoCreated?: boolean;
  totalQueries: number;
  lastSeen?: string;
  isOnline: boolean;
}

export interface WebhookRule {
  id: string;
  name: string;
  enabled: boolean;
  type: 'telegram' | 'url';
  telegram?: { botToken: string; chatId: string; parseMode?: string };
  url?: {
    endpoint: string;
    method?: string;
    headers?: Record<string, string>;
    bodyTemplate?: string;
  };
  triggers: {
    onThreat: boolean;
    onNewSender: boolean;
    onHighQpm: boolean;
    qpmThreshold: number;
  };
  cooldownMs: number;
}

export interface BgpStatus {
  local_as: number;
  router_id: string;
  connected_peers: number;
  peer_count: number;
}

export interface BgpRoute {
  prefix: string;
  source?: string;
  expires_at?: string;
}

export interface BgpPeer {
  asn: number;
  address: string;
  tenant_name?: string;
  connected: boolean;
  session_state?: string;
  stats?: { uptime?: string };
}

export interface LogixyRecord {
  id?: string;
  timestamp?: string;
  hostname?: string;
  sourceIP?: string;
  severity?: number;
  severityName?: string;
  tag?: string;
  message?: string;
}

export interface NetflowTalker {
  ip?: string;
  src_ip?: string;
  dst_ip?: string;
  SrcIP?: number;
  port?: number;
  count?: number;
  protocol?: string;
  packets?: number;
  bytes?: number;
  pps?: number;
  bps?: number;
  PPS?: number;
  BPS?: number;
  Flows?: number;
  flows?: number;
  syn_packets?: number;
  dns_packets?: number;
}

export interface NetflowAttack {
  id?: string;
  type?: string;
  attack_type?: string;
  source_ip?: string;
  src_ip?: string;
  dst_ip?: string;
  target_ip?: string;
  pps?: number;
  bps?: number;
  severity?: string;
  timestamp?: string;
}

export interface NetflowFlow {
  src_ip?: string;
  dst_ip?: string;
  SrcIP?: number;
  DstIP?: number;
  src_port?: number;
  dst_port?: number;
  SrcPort?: number;
  DstPort?: number;
  protocol?: number;
  Protocol?: number;
  packets?: number;
  bytes?: number;
  Packets?: number;
  Bytes?: number;
  flow_version?: string;
  FlowVersion?: number;
  exporter_vendor?: string;
  ExporterVendor?: string;
  timestamp?: number;
  Timestamp?: number;
}

export interface GeoPoint {
  ip: string;
  countryCode: string;
  countryName: string;
  city?: string;
  lat: number;
  lon: number;
  asn?: number;
  org?: string;
  isPrivate?: boolean;
}

export interface GeoArc {
  id: string;
  engine: string;
  srcIP: string;
  dstIP: string;
  src: GeoPoint;
  dst: GeoPoint;
  count: number;
  packets: number;
  bytes: number;
  threat: boolean;
  category: string;
  protocol?: string;
  lastSeen: string;
}

export interface GeoCountryAgg {
  code: string;
  name: string;
  lat: number;
  lon: number;
  count: number;
  threats: number;
  packets: number;
  bytes: number;
}

export interface GeoCorridorAgg {
  key: string;
  srcCode: string;
  srcName: string;
  dstCode: string;
  dstName: string;
  count: number;
  threats: number;
  packets: number;
  bytes: number;
}

export interface GeoMapResponse {
  geoip: {
    loaded: boolean;
    cityDb?: boolean;
    countryDb?: boolean;
    asnDb?: boolean;
    home?: GeoPoint;
  };
  summary: {
    totalArcs: number;
    threatArcs: number;
    totalEvents: number;
    totalPackets: number;
    totalBytes: number;
    srcCountries: number;
    dstCountries: number;
  };
  arcs: GeoArc[];
  topSourceCountries: GeoCountryAgg[];
  topDestCountries: GeoCountryAgg[];
  topCorridors: GeoCorridorAgg[];
}

export function formatNetflowIP(v?: string | number): string {
  if (typeof v === 'string' && v) return v;
  if (typeof v === 'number' && Number.isFinite(v) && v > 0) {
    return `${(v >>> 24) & 255}.${(v >>> 16) & 255}.${(v >>> 8) & 255}.${v & 255}`;
  }
  return '-';
}

export async function apiJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  if (!res.ok) {
    const msg = await res.text().catch(() => '');
    throw new Error(msg || `HTTP ${res.status}`);
  }
  return res.json() as Promise<T>;
}

// btoa() rejects code points above 255, so encode the UTF-8 bytes first.
export function encodeBasicAuth(user: string, pass: string): string {
  let binary = '';
  for (const byte of new TextEncoder().encode(`${user}:${pass}`)) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

export function getBgpAuthHeader(): Record<string, string> {
  const pass = localStorage.getItem('dpi_bgp_pass') || '';
  if (!pass) return {};
  const user = localStorage.getItem('dpi_bgp_user') || 'admin';
  return { Authorization: `Basic ${encodeBasicAuth(user, pass)}` };
}

export function formatExpiry(value?: string): string {
  if (!value) return 'permanent';
  const d = new Date(value);
  if (Number.isNaN(d.getTime()) || d.getUTCFullYear() < 1970) return 'permanent';
  return d.toLocaleString();
}

export function formatUptime(sec: number): string {
  const s = Math.max(0, Math.floor(sec || 0));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d}d ${h}h`;
  if (h > 0) return `${h}h ${m}m`;
  return `${m}m ${s % 60}s`;
}

export function formatCompactBytes(bytes: number): string {
  const n = Number(bytes || 0);
  if (n >= 1e9) return `${(n / 1e9).toFixed(2)} GB`;
  if (n >= 1e6) return `${(n / 1e6).toFixed(2)} MB`;
  if (n >= 1e3) return `${(n / 1e3).toFixed(1)} KB`;
  return `${n} B`;
}
