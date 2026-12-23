# FlatScan: ringkasan audit

**Kesimpulan:** pertahankan FlatScan sebagai alat triase statis lintas format dan pelaporan. Prioritaskan integritas bukti dan pembatasan sumber daya sebelum menambah deteksi atau integrasi.

| Prioritas | Perbaikan | Kriteria penerimaan |
|---|---|---|
| P1 | Hash dan parser memakai snapshot input yang sama. | Hash laporan merepresentasikan snapshot yang dianalisis; batas cakupan byte dilaporkan terpisah. |
| P1 | Batasi waktu, disk, dan memori Web GUI; batasi kerja kumulatif parser ZIP/APK/DEX. | Pekerjaan yang melampaui deadline berhenti sebelum slot digunakan ulang; limit dilaporkan sebagai cakupan parsial. |
| P1 | Batasi ekspor Web GUI ke direktori job. | Semua output scan web tetap berada di direktori job, terlepas dari konfigurasi CLI awal. |
| P2 | Koreksi semantik STIX. | `Low suspicion` tidak diekspor sebagai `benign`; observable yang belum dinilai tidak dipromosikan menjadi indikator berbahaya. |
| P2 | Jalankan pilot benchmark offline. | Ukur kualitas dan cakupan per fitur dengan fixture benign berlabel; laporkan waktu dan peak RSS terpisah. |

## Posisi dibandingkan alat lain

FlatScan menggabungkan triase lintas format dan laporan. Untuk kedalaman spesifik, gunakan capa sebagai pembanding bukti kapabilitas, FLOSS untuk pemulihan string, YARA-X untuk validasi draft rule, DiE untuk identifikasi toolchain/packer, Manalyze atau PEStudio untuk inspeksi PE, serta oletools untuk Office. ClamAV adalah pembanding opsional untuk perilaku antivirus, bukan untuk kelengkapan laporan. Matriks ini berbasis dokumentasi dan inspeksi sumber, bukan benchmark; belum ada klaim parity, performa relatif, ataupun recall malware.

## Verifikasi dan referensi

Pada working tree yang diaudit (HEAD `0545c85` dengan perubahan lokal), suite Go dengan race detector, `go vet`, dan Playwright Chromium lulus. Coverage package utama 65,6%. `govulncheck` tidak konklusif karena versi Go yang dipakai membangun binarinya tidak cocok dengan toolchain lokal.

- [Audit Web GUI dan release](audit-web-notes.md)
- [Audit engine dan ekspor](audit-engine-notes.md)
- [Matriks pembanding dan protokol benchmark](audit-comparison-notes.md)
