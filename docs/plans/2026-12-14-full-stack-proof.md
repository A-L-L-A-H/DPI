# Rencana: Full-Stack Proof — buktikan 4 engine berjalan bersama

Tanggal: 2026-12-14
Status: menunggu persetujuan
Repo: `DPI` (branch `feat/unified-go-dpi-control-plane`)

## Kenapa ini langkah berikutnya

Sesi audit kemarin membuktikan kode benar di level unit test dan satu engine
(syslog) hidup sendiri. Yang **belum pernah** dibuktikan:

1. `docker compose up -d --build` — perintah yang dijanjikan README — belum
   pernah dijalankan setelah refactor ke Go.
2. `netflow-engine`, `bgp-rtbh`, `logixy-engine` belum pernah hidup bersama
   `syslog-engine`; tab NetFlow, BGP, dan Logixy di dashboard baru terlihat
   dalam keadaan *standby/error*, bukan berisi data.
3. Kartu baru (Flood Vectors, Pipeline Health, War Map ASN, Logixy SSE) belum
   pernah menerima data asli dari engine-nya.

Tanpa langkah ini, semua yang dibangun belum terbukti sebagai produk yang bisa
dijalankan. CI/release (kandidat lain) lebih baik dipasang setelah baseline
"stack ini jalan" diketahui.

## Tujuan

1. Seluruh stack compose naik dan sehat di host ini (4 container), atau
   ketergantungan eksternal yang mati terdokumentasi eksplisit.
2. Trafik nyata dikirim ke tiap engine: syslog UDP, logixy UDP, NetFlow UDP,
   dan route blackhole via API BGP.
3. Dashboard `http://localhost:3000` menampilkan kelima tab dengan data hidup,
   tanpa error console tak terduga.
4. Setiap defect yang ditemukan diperbaiki; defect di kode Go/TS lewat TDD,
   defect compose/env/README langsung.
5. Runbook terverifikasi: perintah, port, env, dan matriks ketergantungan
   eksternal ditulis ke README.

## Non-goals

- Deploy ke Coolify/VPS (server MCP `coolify` gagal start turn ini; milestone
  terpisah, butuh otorisasi ROCKSOUL untuk prod).
- Promosi repo ke `managed` (repo-strict + CI + release-please) — milestone
  berikutnya setelah stack terbukti.
- Auth dashboard/hub — perubahan perilaku dengan dampak UX (SSE tidak bisa
  kirim header), dibahas terpisah.

## Temuan recon yang membentuk rencana

| Temuan | Dampak ke rencana |
|---|---|
| `bgp-rtbh` memakai `network_mode: host`; Docker Desktop Windows memetakan host networking ke VM Linux, bukan Windows | `syslog` (bridge) mungkin tidak bisa menjangkau BGP via `host.docker.internal:8082`. Rencana: verifikasi; jika gagal, fallback ke bridge + publish `179/tcp`,`8082`, `BGP_API_URL=http://bgp-rtbh:8082` |
| `logixy` menunjuk ClickHouse remote `160.22.193.46:8123` dengan placeholder password | Uji degradasi anggun (ring buffer + SSE tetap jalan) tanpa ClickHouse; ClickHouse lokal hanya opsi ad-hoc `docker run`, bukan layanan compose baru |
| `netflow-engine` di compose hanya publish port, tanpa env Redis | RedisStore opsional — verifikasi jalur in-memory; Redis tidak ditambahkan |
| `netflow-engine` Dockerfile menjalankan `go mod tidy` saat build | Build pertama bisa lambat/gagal bila network builder tertutup — dicatat sebagai kandidat perbaikan Dockerfile |
| `syslog` mount GeoIP dari `_archive/syslog-js/src/database` | Pastikan file `.mmdb` ada dan terbaca di container |
| Port host yang dipakai: 3000, 3001, 514/udp, 5150/udp, 5055/udp, 8080, 8082, 179/tcp | Preflight cek bentrok sebelum up |
| Belum ada generator NetFlow di repo | Buat generator sekali pakai di `tmp/` (gitignored), bukan kode produk |

## Pendekatan yang dipertimbangkan

- **A. Promosi repo managed + CI/release** — sesuai kontrak workspace
  (`repo-coverage.json` menandai DPI `unmanaged`, "promote only after per-repo
  audit"; audit sudah selesai). Nilai: gerbang otomatis. Alasan ditunda: CI
  lebih bermakna setelah baseline runtime diketahui; juga menyentuh setelan
  repo (branch `dev`, protection) dan katalog di repo kontrol.
- **B. Auth untuk hub dashboard** — celah nyata: `syslog-engine` tidak punya
  middleware auth sama sekali; siapa pun yang menjangkau `:3000` bisa mengubah
  blocklist, domain rule, sender, dan memicu clear cache. Alasan ditunda:
  EventSource/SSE tidak bisa mengirim header Basic auth, jadi butuh desain
  sesi/cookie — brainstorm tersendiri.
- **C. Full-stack proof (dipilih)** — satu-satunya yang memvalidasi janji
  README dan mengisi dashboard dengan data asli; tetap di dalam repo DPI; hasil
  akhirnya konkret dan bisa difoto.

## Langkah eksekusi

1. **Preflight**
   - `docker compose config -q`
   - Cek port bentrok (`netstat -ano` untuk 3000/3001/8080/8082/514/5150/5055)
   - Pastikan `_archive/syslog-js/src/database/*.mmdb` ada
   - Verifikasi: output bersih, tidak ada port terpakai proses lain

2. **Build semua image**
   - `docker compose build`
   - Verifikasi: 4 image terbangun; catat kegagalan Dockerfile (kandidat fix
     pertama, mis. `go mod tidy` netflow)

3. **Naikkan inti (logixy, syslog, netflow-engine)**
   - `docker compose up -d logixy syslog netflow-engine`
   - Verifikasi: ketiga healthcheck `healthy`; `curl :3000/health`,
     `:3001/health`, `:8080/health`
   - Cek log `logixy` untuk degradasi ClickHouse (diharapkan, bukan bug)

4. **Naikkan BGP dan perbaiki jalur jaringan bila perlu**
   - `docker compose up -d bgp-rtbh`
   - Verifikasi `:8082/health` dari host dan dari dalam container `syslog`
     (`docker exec syslog wget -qO- http://host.docker.internal:8082/health`)
   - Jika container syslog tidak bisa menjangkau BGP: ubah `bgp-rtbh` ke
     bridge + publish port, arahkan `BGP_API_URL` ke `http://bgp-rtbh:8082`,
     ulangi verifikasi. Keputusan dicatat di komentar compose.

5. **Seed trafik nyata**
   - syslog: kirim 8–10 baris DNS via UDP `:514` (PowerShell UdpClient)
   - logixy: kirim baris RFC 3164 via UDP `:5150`; verifikasi REST
     `/api/logixy/api/logs` dan SSE `/api/logixy/api/logs/stream` lewat proxy
   - NetFlow: generator sekali pakai `tmp/netflow-seed/main.go` mengirim v5
     (dan v9 bila cepat) ke `127.0.0.1:5055` dengan IP publik agar War Map
     terisi; kirim volume SYN kecil untuk melihat detektor bila ambang cocok
   - BGP: login `admin/admin` (default compose), announce `203.0.113.5/32`
     via API, withdraw setelah terverifikasi
   - Verifikasi per engine: `/api/v1/analytics`, `/api/netflow/top-talkers`,
     `/api/netflow/flows`, `/api/netflow/pipeline` (atau nama aktual),
     `/api/bgp/routes`

6. **Verifikasi browser penuh**
   - Reload tab dashboard; kelima tab diperiksa dengan data hidup
   - Cek console: hanya 502 yang memang diharapkan (jika ada layanan mati)
   - Screenshot tiap tab sebagai bukti; reset viewport setelah selesai

7. **Perbaiki defect yang muncul**
   - Kode Go/TS: TDD (tes gagal → fix → hijau), lalu `go vet && go test` di
     modul terkait dan `bun run build`
   - Compose/env/README: perbaikan langsung + verifikasi ulang langkah terkait

8. **Teardown + dokumentasi**
   - `docker compose down`
   - README: tambah bagian "Verified stack" (tanggal, versi Docker, perintah,
     matriks ketergantungan eksternal: ClickHouse remote, SUPUR auth, peer
     BGP tidak ada)
   - Commit + push (tanpa bypass hook)

## Kriteria selesai

- [ ] `docker compose up -d --build` sukses; 4 container sehat
- [ ] Kelima tab dashboard menampilkan data hidup (bukti screenshot)
- [ ] Alur BGP announce → RIB → withdraw terbukti lewat UI/API
- [ ] Logixy SSE mengalir lewat proxy `:3000`
- [ ] Tidak ada error console tak terduga
- [ ] Defect yang ditemukan diperbaiki + tesnya
- [ ] README memuat runbook terverifikasi
- [ ] `docker compose down` bersih

## Risiko

- **ClickHouse remote mati/kredensial placeholder** → logixy tetap jalan
  RAM-only; dicatat sebagai kondisi yang didukung, bukan kegagalan.
- **BGP port 179 / host networking di Docker Desktop Windows** → fallback
  bridge direncanakan; bila tetap gagal, BGP dijalankan mode tanpa listener
  dan diuji lewat API (RIB tetap terbukti).
- **NetFlow seeding lambat** → generator v5 minimal cukup; v9 hanya bila v5
  sudah terbukti.
- **Build image butuh network** (go mod, bun) → kegagalan build adalah temuan
  yang harus diperbaiki, bukan alasan melewati langkah.

## Kandidat berikutnya (setelah milestone ini)

1. Promosi repo managed: `.repo-policy.json`, CI self-hosted (`ci-gate`),
   branch `dev`, release-please, artefak Windows.
2. Auth hub dashboard (sesi/cookie agar SSE tetap jalan).
3. Deploy Coolify/VPS (butuh MCP `coolify` hidup atau jalur SSH + ROCKSOUL).
