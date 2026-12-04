# WinGuard Inspector

WinGuard Inspector adalah aplikasi desktop dan CLI untuk memeriksa pemakaian disk, file tersembunyi, serta risiko penghapusan folder di Windows. Pemindaian berjalan lokal. Dari aplikasi desktop, pengguna bisa memindahkan folder yang lolos pemeriksaan ke Recycle Bin atau karantina terenkripsi.

## Instalasi dan pemindaian

Jalankan dari direktori proyek di PowerShell pada Windows 10 atau 11 dengan Python 3.11 atau lebih baru.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m src.ui
.\.venv\Scripts\python.exe -m src "$env:LOCALAPPDATA\Temp"
.\.venv\Scripts\python.exe -m src "D:\Projects" --workers 4
```

Di GUI, pilih drive atau folder dan klik **Pindai**. Gunakan filter folder sampah yang aman, tersembunyi, mencurigakan, atau lebih besar dari 500 MB. Pilih baris pada pohon folder untuk membaca alasan skor, proses aktif, atribut, dan hash temuan. Tombol **Startup** menampilkan isi folder Startup serta Registry Run dan RunOnce untuk pengguna aktif dan komputer. [Referensi Registry Run dan RunOnce](https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys)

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

PyInstaller membuat `dist\WinGuard-Inspector.exe` dan file checksum. Build standar memakai UAC `asInvoker`. Untuk satu sesi yang membutuhkan akses tambahan, pilih **Run as administrator** di Explorer. Gunakan `build.py --uac-admin` hanya untuk membuat varian terpisah dengan permintaan UAC saat startup. [Manifest aplikasi Windows di PyInstaller](https://pyinstaller.org/en/stable/spec-files.html#windows)

Kode WinGuard Inspector memakai [lisensi MIT](LICENSE). Dependensi pihak ketiga mengikuti lisensinya masing-masing.
