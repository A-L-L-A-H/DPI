# GoBGP RTBH Service

Service ini berfungsi sebagai **Remote Triggered Black Hole (RTBH)** server. Ia secara otomatis mengambil daftar IP/CIDR yang diblokir dari **Syslog Endpoint** dan mengumumkannya via BGP ke router edge (misal: MikroTik) untuk memblokir trafik berbahaya (DDoS, Malware, dll) di sisi router.

## Arsitektur

1. **Fetch**: Service mengambil blacklist dari `http://syslog:3000/api/v1/blacklist` (IP & CIDR).
2. **Inject**: Service menyuntikkan route `/32` (untuk IP) atau prefix asli (untuk CIDR) ke dalam tabel BGP lokal.
3. **Announce**: GoBGP mengumumkan route tersebut ke Peer (Router MikroTik) dengan atribut:
   - **Next-Hop**: `192.0.2.1` (IP Blackhole standar RFC 5735)
   - **Community**: `65535:666` (Standar Blackhole Community - *Coming Soon*)

## Konfigurasi

Environment Variables (lihat `docker-compose.yml`):

| Variable | Deskripsi | Default |
|----------|-----------|---------|
| `BGP_LOCAL_AS` | ASN Service ini | `65001` |
| `BGP_ROUTER_ID` | IP/ID Service ini | `127.0.0.1` (Ganti dengan IP Host) |
| `BGP_PORT` | Port Listen BGP | `179` |
| `BGP_PEER_AS` | ASN Router Peer | `65000` |
| `BGP_PEER_ADDR` | IP Router Peer | `192.168.1.1` |
| `SYSLOG_ENDPOINT` | URL Blacklist | `http://syslog:3000/api/v1/blacklist` |

## Panduan Setup MikroTik

Agar MikroTik dapat menerima instruksi blokir dari service ini, lakukan langkah berikut:

### 1. Buat Route Blackhole (Wajib)
Buat static route untuk Next-Hop `192.0.2.1` yang diarahkan ke tipe `blackhole`. Ini kuncinya: semua trafik yang diarahkan ke IP ini akan didrop silent oleh CPU router.

```bash
/ip route
add dst-address=192.0.2.1/32 type=blackhole comment="RTBH Blackhole Next-Hop"
```

### 2. Konfigurasi BGP Peering (RouterOS v6)

Sesuaikan IP `remote-address` dengan IP server tempat container `bgp-rtbh` berjalan.

```bash
# 1. Konfigurasi Filter untuk menerima route Blackhole
/routing filter
add chain=RTBH-IN action=accept bgp-next-hop=192.0.2.1 comment="Accept RTBH by Next-Hop"
add chain=RTBH-IN action=discard comment="Discard others"

# 2. Konfigurasi Peer
/routing bgp peer
add name="GoBGP-RTBH" \
    remote-address=192.168.1.100 \
    remote-as=65001 \
    instance=default \
    multihop=yes \
    in-filter=RTBH-IN \
    hold-time=30s \
    keepalive-time=10s
```

### 3. Konfigurasi BGP Peering (RouterOS v7)

```bash
# 1. Konfigurasi Filter Rule
/routing filter rule
add chain=RTBH-IN rule="if (bgp-next-hop == 192.0.2.1) { action accept; }"
add chain=RTBH-IN rule="action reject;"

# 2. Konfigurasi Connection
/routing bgp connection
add name="GoBGP-RTBH" \
    remote.address=192.168.1.100 .as=65001 \
    local.role=ebgp \
    input.filter=RTBH-IN
```

## Cara Testing

1. **Jalankan Service**: `docker-compose up -d`
2. **Cek Log**: `docker-compose logs -f bgp-rtbh`
   - Pastikan ada log `[GoBGP] Peer added` dan `[GoBGP] Announcing blackhole`.
3. **Cek di MikroTik**:
   - `RouterOS v6`: `/ip route print where bgp`
   - `RouterOS v7`: `/ip/route/print where dhcp=false and dynamic=false` (atau filter bgp)
   - Route yang di-inject harus muncul dengan status `ADb` (Active, Dynamic, bgp) atau `Db` dan gateway-nya `192.0.2.1 (reachable)`.
   - Coba ping IP yang diblokir, harusnya **Request Timed Out** (bukan Destination Unreachable).
