## 1. Gambaran Produk

SOC-App adalah dashboard terpadu untuk Security Operations Center yang memungkinkan monitoring dan manajemen keamanan jaringan secara real-time. Aplikasi ini mengintegrasikan layanan BGP-RTBH, NetFlow Engine, dan Syslog untuk memberikan visibilitas lengkap terhadap ancaman keamanan.

Target pengguna: Tim SOC, network administrator, dan security analyst yang membutuhkan alat terpusat untuk monitoring, deteksi ancaman, dan respons insiden keamanan jaringan.

## 2. Fitur Utama

### 2.1 Peran Pengguna

| Peran | Metode Registrasi | Izin Utama |
|------|---------------------|------------------|
| Admin | Registrasi manual oleh super admin | Mengelola user, konfigurasi sistem, semua fitur |
| Operator | Registrasi dengan approval admin | Monitoring, trigger BGP, view logs |
| Viewer | Registrasi self-service | View-only access ke semua data |

### 2.2 Modul Fitur

Dashboard SOC-App terdiri dari halaman-halaman utama berikut:

1. **Dashboard Utama**: Overview keamanan jaringan, widget status layanan, alert terbaru, dan metrik utama.
2. **BGP RTBH Management**: Manajemen prefix, trigger blacklist, monitoring status BGP.
3. **NetFlow Analytics**: Analisis traffic, deteksi anomali, top talkers, dan pattern analysis.
4. **Syslog Monitor