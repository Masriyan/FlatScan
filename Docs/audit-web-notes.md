# FlatScan — catatan audit web, resource limits, dan CI/release

**Metode:** review statis atas working tree lokal, termasuk perubahan yang belum di-commit. Nomor baris merujuk ke snapshot tersebut. Tidak menjalankan scanner, browser, workflow, atau sampel; tidak ada PoC atau langkah reproduksi. Severity di bawah adalah prioritas relatif untuk GUI lokal single-user, bukan CVSS.

## Temuan

### W-01 · Sedang — Retention tidak menghentikan worker scan

- **Bukti:** `source go/web.go:155–169` menghapus direktori dan entri job yang kedaluwarsa, tetapi `:435–455` baru mengembalikan slot setelah worker keluar. `:466–498` menjalankan scan tanpa context/deadline per job. HTTP timeouts di `:173–184` tidak membatasi pekerjaan background.
- **Dampak:** parser atau export yang macet dapat menahan slot setelah job hilang dari UI; jika semua slot tertahan, antrean tidak bisa maju. Penghapusan direktori yang masih dipakai juga dapat mengganggu output.
- **Mitigasi:** teruskan context dengan deadline melalui scan, parser yang mendukung cancel, dan export. Untuk menjamin batas atas pada parser yang tidak kooperatif, gunakan worker process terisolasi dengan batas waktu, CPU, dan memori. Hentikan dan tunggu worker keluar sebelum reclaim slot dan hapus workspace; laporkan timeout secara eksplisit.

### W-02 · Sedang — Batas concurrency tidak membatasi total disk dan heap

- **Bukti:** `source go/web.go:22–28,309–354` membatasi upload individual dan aktivitas in-flight. `:419–421,507–548` menyimpan workspace, export, dan `ScanResult` penuh per job; `:99–102,146–169` hanya membatasi berdasarkan umur, tidak berdasarkan jumlah atau byte. Download pack melakukan kompresi setiap permintaan (`:789–797,821–859`) tanpa limiter tersendiri. Compare juga memindai semua job yang ditahan sambil memegang read lock (`:612–638`).
- **Dampak:** pemakaian lokal berulang dapat menekan disk dan heap meski jumlah worker terkendali; download paralel menambah beban CPU/I/O. Batas upload bukan batas ukuran semua output atau konsumsi heap parser.
- **Mitigasi:** tetapkan kuota global dan per-job (jumlah job, workspace dan artifact bytes, ukuran hasil), reservasi kapasitas sebelum menerima upload, perhitungkan spill multipart, dan evict hasil selesai saat mendekati kuota. Gunakan limiter download terpisah dan buat pack sekali dalam kuota. Pindahkan penghapusan filesystem ke luar lock global dengan lifecycle yang tetap sinkron terhadap worker/download.

### W-03 · Sedang — Konfigurasi CLI dapat menulis output di luar workspace web

- **Bukti:** `source go/web.go:466–496` menyalin config server. `YARAPath`, `SigmaPath`, `STIXPath`, dan `ReportPackPath` hanya ditimpa saat toggle terkait aktif; jika tidak aktif, path CLI yang sudah terisi tetap terbawa. `source go/main.go:357–382` melakukan export berdasarkan path non-kosong.
- **Dampak:** bersyarat pada startup dengan flag output terkait; job web dapat mengabaikan toggle OFF, menulis ke lokasi yang ditentukan saat startup, atau menimpa output job lain. Ini bukan temuan bahwa request HTTP bisa menentukan arbitrary path.
- **Mitigasi:** bangun config khusus web dengan allowlist field, atau kosongkan semua destination sebelum menetapkan tujuan per job. Pisahkan metadata filename dari nama penyimpanan internal dan pastikan semua export web berada di workspace job.

### W-04 · Rendah — Cache dan retensi data browser tidak konsisten

- **Bukti:** compare menetapkan `Cache-Control: no-store`, tetapi result dan download tidak (`source go/web.go:683–698,729–757,760–813`). UI menyimpan hasil lengkap ke `state.jobs` (`source go/web_ui.go:877–883`), sedangkan hanya history yang dibatasi 12 entri (`:1855–1858,1873`). Triage disimpan di `localStorage` dengan key berbasis hash atau filename (`:885–893`).
- **Dampak:** hasil yang sudah kedaluwarsa di server bisa tetap berada di heap tab atau cache browser, bergantung pada browser. Metadata triage dapat bertahan lintas sesi. Riwayat yang dibatasi tidak mencegah pertumbuhan heap tab.
- **Mitigasi:** terapkan `no-store` pada semua respons API sensitif; batasi/evict `state.jobs` sejalan dengan history dan TTL; sediakan Clear session/triage dan jelaskan persistensinya. `no-store` tidak menghapus file yang sengaja diunduh.

### W-05 · Hardening — Browser boundary bukan autentikasi, CSP masih mengizinkan inline script

- **Bukti:** bind IPv4 loopback dan validasi Host/Origin sudah ada (`source go/web.go:173–187,238–261`), tetapi Origin yang kosong diterima dan allowlist Origin tidak dipasangkan dengan Host. Result, compare dan download memakai ID sebagai akses; ID memuat timestamp dan empat byte random (`:365,612–616,695–702,760–778`). CSP menggunakan `script-src 'unsafe-inline'` (`:264–275`), sementara beberapa panel membangun HTML dari hasil scan (`source go/web_ui.go:1119–1174,1209–1236,1258–1308`). Tidak ada klaim injection terkonfirmasi.
- **Mitigasi:** pertahankan loopback-only; jangan publish lewat proxy atau port-forward. Jika host lokal tidak sepenuhnya dipercaya, tambahkan sesi per peluncuran, CSRF check yang terikat origin canonical untuk mutasi, pemeriksaan ownership job, dan ID acak minimal 128 bit. Gunakan script same-origin terpisah atau hash/nonce CSP; utamakan DOM API dengan `textContent` dan encoding sesuai konteks untuk data sampel.

### CI-01 · Sedang — Tool dan action CI tidak sepenuhnya dipin

- **Bukti:** `.github/workflows/ci.yml:33–37,68–85,111–134` memakai tag mayor untuk actions, serta `latest` untuk versi lint dan govulncheck. Workflow punya `contents: read` (`:11–12`), yang membatasi token tetapi tidak membuat build/test reproducible.
- **Mitigasi:** pin actions ke full commit SHA, pin versi tool, dan gunakan update otomatis yang direview. Nonaktifkan checkout credential persistence bila tidak dibutuhkan. Pertahankan permission minimum dan pisahkan PR checks dari publish. Tambahkan secret/dependency review gates serta job timeouts pada pemeriksaan yang belum memilikinya.

### REL-01 · Sedang bila mendistribusikan binary — Cross-build tidak memverifikasi provenance release

- **Bukti:** `.github/workflows/ci.yml:3–9,88–106` memicu CI pada push `main`, PR, atau schedule dan membuang hasil cross-build ke `/dev/null`. Tidak ditemukan workflow publish release dalam checkout ini. Status GitHub Releases, branch protection, dan proses manual di luar repo tidak diverifikasi.
- **Mitigasi:** buat workflow release dari protected tag dengan environment approval. Uji dan publikasikan artifact yang sama, hasilkan SHA-256 manifest, SBOM, dan signed provenance/attestation, lalu dokumentasikan langkah verifikasi. Batasi write permission pada job publish dan jangan jalankan publish dari PR.

## Kontrol yang sudah ada

Loopback bind, Host/Origin allowlist, header dan body timeouts, upload/queue caps, direktori temporer per job, attachment downloads, serta `nosniff`, frame denial, dan `no-referrer`. CI sudah mendefinisikan matrix lintas OS, race detector, browser smoke, cross-build, lint, govulncheck dan fuzz smoke (`.github/workflows/ci.yml:19–158`). Prioritas perbaikan: lifecycle worker dan kuota, isolasi config output, lalu pinning/provenance release dan hardening browser.
