# NEXUS OSINT

Dashboard OSINT berbasis HTML, CSS, dan JavaScript. Aplikasi berjalan di browser dan menyimpan riwayat menggunakan IndexedDB pada perangkat yang sama.

## Fitur
- Domain & DNS: A, AAAA, MX, NS, TXT, CNAME melalui Google DNS-over-HTTPS.
- IP lookup: informasi IP publik melalui ipwho.is. Hanya gunakan untuk IP milik sendiri/yang diizinkan.
- Email check: validasi format dan DNS MX; bukan pencarian pemilik atau pemeriksaan kebocoran.
- Username search: membuat tautan pencarian sumber publik untuk pemeriksaan manual.
- File metadata + SHA-256: nama, ukuran, tipe, ekstensi, tanggal modifikasi, dan hash dihitung lokal.
- RDAP: data registrasi domain publik.
- Certificate Transparency: hostname yang tercatat pada sertifikat publik (pasif).
- Website public files: robots.txt dan security.txt; bergantung pada dukungan CORS.
- URL analyzer offline: uraikan URL dan indikator sederhana tanpa mengunjungi tautan.
- DNS security audit: SPF, DMARC, CAA, DNSKEY, DS, SOA.
- Hash & text tools: SHA-256 teks dan Base64 encode/decode lokal.
- Domain compare: bandingkan record DNS dua domain.
- Report Center: ringkasan database serta ekspor JSON/CSV.
- Database lokal: IndexedDB.
- Export: JSON seluruh riwayat dan JSON/CSV per kebutuhan.

## Menjalankan di Android (Termux)
1. Pasang Termux dari sumber tepercaya dan buka.
2. Jalankan:
   ```sh
   pkg update -y
   pkg install python -y
   ```
3. Ekstrak ZIP NEXUS OSINT ke folder yang mudah ditemukan, misalnya `Download/nexus-osint`.
4. Masuk ke folder tersebut. Contoh:
   ```sh
   cd /storage/emulated/0/Download/nexus-osint
   ```
5. Jalankan server:
   ```sh
   python -m http.server 8080
   ```
6. Buka browser Android dan kunjungi:
   `http://127.0.0.1:8080`

Jika akses folder ditolak, salin/ekstrak folder ke direktori home Termux lalu jalankan server dari sana.

## Menjalankan di PC
- Ekstrak ZIP.
- Buka terminal pada folder proyek.
- Jalankan `python -m http.server 8080`.
- Buka `http://127.0.0.1:8080`.

Bisa juga dibuka langsung melalui `index.html`, tetapi penggunaan server lokal lebih konsisten.

## Catatan teknis
- Internet dibutuhkan untuk lookup DNS dan IP.
- Data investigasi tersimpan di browser/perangkat tersebut, bukan database online. Menghapus data situs/browser dapat menghapus riwayat.
- API publik pihak ketiga dapat berubah, membatasi permintaan, atau tidak tersedia.
- Karena browser membatasi akses lintas-domain, tool ini tidak mencoba memindai port, melakukan brute force, mengakses akun, atau melewati autentikasi.
- Username search hanya membuka mesin pencari; tidak memverifikasi kepemilikan akun.
- Hasil IP tidak menunjukkan alamat rumah dan bisa meleset.

## Penggunaan bertanggung jawab
Gunakan hanya untuk domain, IP, email, file, dan sistem yang kamu miliki atau mendapat izin untuk periksa. Jangan gunakan untuk doxxing, stalking, mengambil data privat, atau mengakses akun tanpa izin.
