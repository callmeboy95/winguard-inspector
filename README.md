# WinGuard Inspector

WinGuard Inspector adalah aplikasi portabel untuk memeriksa penggunaan disk, file tersembunyi, dan program yang berjalan otomatis di Windows. Aplikasi membantu menilai risiko sebelum memindahkan folder atau mengubah konfigurasi startup. Pemindaian berjalan lokal.

**[Unduh v1.1.0 untuk Windows x64](https://github.com/callmeboy95/winguard-inspector/releases/download/v1.1.0/WinGuard-Inspector.exe)** · [Catatan rilis dan checksum](https://github.com/callmeboy95/winguard-inspector/releases/tag/v1.1.0)

Buka `WinGuard-Inspector.exe` untuk langsung menjalankan aplikasi. Versi portabel sudah menyertakan runtime Python.

## Instalasi dan pemindaian

Jalankan dari direktori proyek di PowerShell pada Windows 10 atau 11 dengan Python 3.11 atau lebih baru.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m src.ui
.\.venv\Scripts\python.exe -m src "$env:LOCALAPPDATA\Temp"
.\.venv\Scripts\python.exe -m src "D:\Projects" --workers 4
```

Di sidebar, pilih **Disk & Folder Inspector**, pilih drive atau folder, lalu klik **Pindai**. Mode **Otomatis** memakai inventaris cepat untuk satu drive. Pilih **Periksa folder ini** untuk melihat alasan skor risiko, proses aktif, atribut, dan hash temuan pada folder tertentu.

Laporan menampilkan total ukuran logis rekursif, jumlah file dan subfolder, serta waktu akses dan perubahan dari metadata Windows. Satuan KB, MB, dan GB memakai kelipatan 1024. Entri hard link dihitung per nama file. Ukuran logis bisa berbeda dari ruang disk yang akan tersedia setelah penghapusan. Symlink, junction, dan reparse point dilewati. Jika ada entri terlewati atau tidak terbaca, totalnya ditandai parsial. File biasa dengan atribut Hidden, System, atau Read-only ditampilkan tersendiri.

## Penilaian risiko

| Status | Skor | Contoh dasar penilaian |
| --- | --- | --- |
| Aman dihapus | 0–20 | Folder kosong atau lokasi cache, Temp, dan CrashDumps terdaftar tanpa temuan yang menaikkan risiko. |
| Hati-hati | 21–70 | Data pribadi, dependensi pengembangan, data aplikasi, kemungkinan sisa instalasi, pemindaian parsial, atau temuan heuristik. |
| Berbahaya | 71–100 | Akar volume, jalur sistem terlindungi, penggunaan oleh proses aktif, pemilik ACL SYSTEM atau TrustedInstaller, atau subfolder berisiko tinggi. |

Aturan berada di `rules/windows_protected_paths.json`. Mesin membaca Registry Uninstall dari HKCU dan HKLM di kedua tampilan WOW64 untuk mengenali aplikasi terkait. Sisa instalasi yang belum terverifikasi tetap berstatus Hati-hati karena folder dapat berisi pengaturan, cadangan, atau data aplikasi portabel. Aturan Temp juga tunduk pada temuan proses, kepemilikan ACL, dan risiko subfolder. Identifikasi proses memakai executable, direktori kerja, dan file terbuka yang dapat dilihat oleh `psutil`. [Registry Uninstall](https://learn.microsoft.com/en-us/windows/win32/msi/uninstall-registry-key), [keterbatasan daftar file terbuka di Windows](https://psutil.readthedocs.io/stable/index.html#psutil.Process.open_files).

## Heuristik file

GUI dan CLI melaporkan executable tersembunyi, ekstensi ganda seperti `dokumen.pdf.exe`, lokasi eksekusi yang perlu dicermati, entropi sampel di atas 7,2 bit per bita, dan tabel sertifikat PE yang hilang atau tidak valid secara struktural. Temuan menyertakan SHA-256 seluruh file bila dapat dibaca. Pemeriksaan PE mencakup struktur tanda tangan tertanam. Verifikasi tanda tangan katalog, rantai sertifikat, dan penerbit berada di luar cakupan versi ini. [Format PE dan tabel sertifikat](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#the-attribute-certificate-table-image-only).

**Penggunaan aman.** Anggap skor sebagai penilaian awal dan tinjau setiap temuan sebelum bertindak. Entropi tinggi juga muncul pada file terkompresi atau installer sah. Snapshot proses dan isi disk bisa berubah setelah laporan dibuat. CLI hanya membaca metadata dan isi file untuk inspeksi.

## Recycle Bin dan karantina

- **Recycle Bin** memakai pemindahan native Windows. Tombol pemindahan dinonaktifkan pada folder berstatus Berbahaya dan hasil parsial. Setelah dua konfirmasi, aplikasi memindai ulang folder, memeriksa identitas dan ukuran, lalu membatalkan pemindahan jika kondisi berubah. [Send2Trash di Windows](https://github.com/arsenetar/send2trash)
- **Karantina** membuat arsip AES-256-GCM sebelum mengirim folder asli ke Recycle Bin. Kunci dibungkus dengan Windows DPAPI milik akun pengguna. Data arsip dan status tersimpan di `%LOCALAPPDATA%\WinGuard Inspector\quarantine_vault`, dengan satu `quarantine_manifest.json` untuk tiap arsip. Pemindahan dapat menambah pemakaian disk karena salinan asli berada di Recycle Bin. [Windows DPAPI](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)
- **Pulihkan** memeriksa integritas arsip, mengekstrak ke direktori sementara, lalu mengembalikan folder ke jalur asal jika jalur masih kosong. Gunakan akun Windows yang sama. Arsip memulihkan konten, struktur folder, waktu perubahan ZIP, serta atribut Hidden, System, dan Read-only pada entri. Recycle Bin menyimpan folder asli untuk pemulihan metadata Windows lengkap seperti ACL dan alternate data streams.

## Startup, Task Scheduler & Service Auditor

Pilih **Startup & Service Auditor → Pindai startup**. Aplikasi membaca Registry Run dan RunOnce (termasuk tampilan 32-bit), folder Startup dan target shortcut, task aktif dengan pemicu boot, logon, atau jadwal berulang, serta layanan Automatic dan Automatic (Delayed Start). Pilih sebuah item untuk melihat perintah, argumen, hasil Authenticode, penerbit, dan SHA-256 ketika target bisa dibaca. Jika ada hasil Disk & Folder Inspector, auditor juga memakai temuan pada folder target sebagai bukti tambahan. [Registry Run dan RunOnce](https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys) · [Windows Authenticode](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust)

| Status | Arti |
| --- | --- |
| Inti Windows | Komponen terlindungi atau tugas internal Windows. Aksi perubahan dikunci. |
| Penting / Perlu ditinjau | Utilitas perangkat keras atau item yang dampaknya belum bisa dipastikan. Gunakan rincian audit untuk peninjauan. |
| Aman dinonaktifkan | Executable dan penerbit terverifikasi cocok dengan daftar aplikasi harian atau layanan opsional. |
| Mencurigakan | Jalur, tanda tangan, perintah interpreter, atau temuan disk memerlukan peninjauan. |

Audit dapat dijalankan di **User Mode**. Tombol **Rincian akses** menampilkan sumber yang sebagian tidak dapat dibaca. Untuk perubahan yang memerlukan izin sistem, gunakan **Restart as Administrator**, setujui permintaan UAC, lalu pilih ulang item yang ingin diubah. Perubahan layanan opsional mengubah mode Automatic menjadi Manual tanpa menghentikan layanan yang sedang berjalan.

Setiap perubahan menyimpan konfigurasi asli dalam `startup_backup_manifest.json` dengan perlindungan Windows DPAPI sebelum mengubah item. Gunakan **Backup & Restore Center → Aktifkan kembali** untuk memulihkan. Jalankan WinGuard dengan akun Windows yang sama, dan gunakan mode Administrator untuk cadangan sistem. Pemulihan menolak menimpa konfigurasi pengganti.

## Pengujian

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

## Build Windows

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-build.txt
.\.venv\Scripts\python.exe build.py
Get-FileHash -Algorithm SHA256 .\dist\WinGuard-Inspector.exe
```

## Roadmap

- **v1.1.0 · Startup & Service Auditor** — Audit Registry, folder Startup, Task Scheduler, layanan Windows, dan pemulihan konfigurasi auto-start.
