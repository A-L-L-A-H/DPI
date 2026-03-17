# Server Memory Leak Fix Recommendations

## Masalah Utama yang Ditemukan:

### 1. Memory Leak pada pendingQueries Map
- Map terus membesar jika banyak query tidak mendapat response
- Cleanup interval 30 detik mungkin tidak cukup untuk traffic tinggi

### 2. Unbounded Growth pada collectiveThreatPatterns  
- LRU eviction hanya terjadi saat mencapai 10k entries
- Bisa menyebabkan memory pressure sebelum eviction

### 3. Multiple setInterval tanpa Error Handling
- Jika ada error dalam interval functions, bisa menyebabkan memory leak
- Tidak ada monitoring untuk interval yang gagal

### 4. UDP Message Handler tanpa Rate Limiting
- Flood UDP messages bisa menyebabkan memory exhaustion
- Tidak ada protection terhadap malicious traffic

## Solusi yang Disarankan:

### 1. Tambahkan Rate Limiting untuk UDP
```javascript
const udpRateLimit = new Map(); // srcIP -> { count, resetTime }
const UDP_RATE_LIMIT = 1000; // max messages per minute per IP
```

### 2. Improve Cleanup Intervals
- Kurangi interval cleanup dari 30s ke 10s untuk pending queries
- Tambahkan emergency cleanup saat memory usage tinggi

### 3. Add Memory Monitoring
- Monitor heap usage dan trigger cleanup saat mencapai threshold
- Log memory stats secara berkala

### 4. Improve Error Handling
- Wrap semua interval functions dengan try-catch
- Add circuit breaker untuk functions yang sering error

### 5. Add Graceful Degradation
- Saat memory tinggi, tolak request baru
- Implement backpressure mechanism