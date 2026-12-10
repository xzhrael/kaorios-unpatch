# kaorios-unpatch

Menghapus hook Kaorios-Toolbox dari `framework.jar` ROM HOS3 CN dan mengemas hasilnya menjadi modul Magisk/KernelSU/APatch yang bisa di-flash. Jalan di Linux, macOS, dan Termux Android.

English: [README.md](README.md)

## Apa itu Kaorios-Toolbox

Kaorios-Toolbox adalah aplikasi sistem berprivileged (`com.kousei.kaorios`) yang ter-bundle di ROM HOS3 CN. Kelas payload-nya ditanam di `framework.jar` dan `services.jar` ROM, lalu memasang hook di bagian dalam framework:

- filter daftar aplikasi (`shouldHideAppListForCaller`, `filterInstallerPackageName`)
- spoof properti sistem (`getSpoofedProperty`)
- penanganan certificate chain KeyStore (`KaoriGetCertificateChain`, `CertificateChainIfNeeded`)
- pembatasan fitur (`KaoriFeatureBlock`)

Hook-nya ada di boot classpath, jadi disable atau uninstall aplikasinya saja tidak menghapusnya. kaorios-unpatch menulis ulang bytecode JAR untuk menetralkan hook dan menyembunyikan aplikasinya, sehingga framework kembali ke perilaku stok.

## Cara kerja

1. **Inspeksi**: mem-parse setiap `classes*.dex` di JAR, membaca constant pool, dan mencari setiap instruksi `invoke` yang menarget kelas Kaorios (`Landroid/security/kaorios/`, `Lcom/kousei/framework/`, `Lcom/android/internal/util/kaorios/`).
2. **Klasifikasi**: DEX yang isinya hanya kelas payload Kaorios dibuang dari JAR; DEX yang mencampur kelas ROM dengan hook dipatch di tempatnya.
3. **Patch**: setiap hook dinetralkan lewat penulisan ulang bytecode. Panggilan void jadi NOP, blok guard early-return dihapus, panggilan filter diganti `move` register yang meneruskan nilai asli, dan pengecekan boolean diganti `const/4 v, 0`.
4. **Verifikasi dan kemas**: checksum DEX SHA-1 dan Adler-32 dihitung ulang, `dexdump` memindai ulang hasilnya kalau tersedia, lalu JAR dibungkus jadi ZIP modul memakai template di `module/`.

JAR sumber tidak pernah dimodifikasi; semua output masuk ke direktori output.

## Kebutuhan

- Python 3.10 atau lebih baru
- Opsional: Android SDK build-tools dengan `zipalign` dan `dexdump`. Tool memakainya kalau ditemukan di `PATH` atau `~/Android/Sdk/build-tools`, dan melewati langkah verifikasi itu kalau tidak ada.

## Cara pakai di PC

Taruh `framework.jar` hasil patch (wajib) dan `services.jar` (opsional) dari ROM ke satu direktori kerja, lalu jalankan:

```bash
cd /path/ke/workdir
/path/ke/kaorios-unpatch
```

atau:

```bash
python3 /path/ke/kaorios-unpatch/scripts/kaorios_unpatch_cli.py --work-dir /path/ke/workdir
```

Tool menginspeksi JAR, mendeteksi generasi Kaorios (v1.0.9, v2.0.3+, v2.0.6+), lalu meminta pilihan profil. Tekan Enter untuk menerima versi hasil deteksi. ZIP siap flash muncul di `out/output/`.

## Cara pakai di Termux

Pasang tool dan daftarkan ke `PATH`:

```bash
pkg install python
# copy atau clone repo ini ke ~/kaorios-unpatch, lalu:
ln -s ~/kaorios-unpatch/kaorios-unpatch $PREFIX/bin/kaorios-unpatch
```

Tarik JAR hasil patch dari device yang sudah rooted. Lokasinya bisa berbeda tiap ROM, cek kedua lokasi ini:

```bash
mkdir ~/kaorios-work && cd ~/kaorios-work
su -c 'cp /system/framework/framework.jar /sdcard/'
su -c 'cp /system_ext/framework/services.jar /sdcard/'  # atau /system/framework/services.jar
cp /sdcard/framework.jar /sdcard/services.jar .
kaorios-unpatch
```

Shebang launcher memakai `/usr/bin/env`, yang di-remap oleh `termux-exec` pada Termux versi sekarang. Kalau launcher tidak mau jalan, jalankan `python3 ~/kaorios-unpatch/kaorios-unpatch`.

Parsing DEX dengan Python murni lebih lambat di HP daripada di PC.

## Flash modul

Copy ZIP ke device, install dari manager Magisk/KernelSU/APatch (Modules, install from storage), lalu reboot. Saat install, modul menghapus APK aplikasi bawaan, XML permission-nya, dan `libkaoripif.so`, membersihkan package cache dan dalvik-cache framework, serta men-disable/uninstall `com.kousei.kaorios` untuk user 0 setelah boot.

## Opsi

```
--work-dir DIR   Direktori berisi framework.jar (default: direktori sekarang)
--profile VER    v1.0.9, v2.0.3+, v2.0.6+, atau auto (melewati prompt interaktif)
--inspect        Cetak laporan hook dan keluar tanpa menulis apa pun
--out DIR        Direktori output (default: <work-dir>/out/output)
```

## Exit code

| Kode | Mode normal | Mode `--inspect` |
|------|-------------|------------------|
| 0 | Modul selesai dibuat | Hook ditemukan |
| 1 | Error (JAR hilang, I/O) | JAR bersih |
| 2 | Patch atau verifikasi gagal | Error |

## Rollback

Disable atau hapus modul di manager, lalu reboot. Modul mengganti file lewat overlay manager, jadi menghapus modul mengembalikan JAR asli.

## Catatan keamanan

Mengganti JAR boot classpath bisa bikin device gagal boot. Simpan salinan `framework.jar` dan `services.jar` asli sebelum flashing, dan jalankan `--inspect` ke JAR hasil output sebelum memasang modul. Boot pertama setelah flashing lebih lama karena ART meng-kompilasi ulang framework yang diganti.

## Struktur repo

```
kaorios-unpatch           Entry point (PC dan Termux)
build_module.sh           Wrapper bash untuk CLI
scripts/
  kaorios_unpatch_cli.py  CLI interaktif, pengemasan, dan exit code
  unpatch_engine.py       Unpatcher bytecode (void-nop, guard-nop, filter-bypass, bool-false)
  dex_inspector.py        Parser DEX dan detektor hook Kaorios
  unpatch_kaorios.py      Script lama berbasis offset v2.0.4.0, disimpan sebagai referensi
module/                   Template modul Magisk yang di-flash di atas ROM
kaori/                    Materi referensi per versi toolbox (template, DEX payload, APK)
```

## Catatan

- DEX yang isinya hanya kelas payload Kaorios dibuang, dan DEX yang tersisa dinomori ulang secara berurutan supaya ART tidak menemui nomor yang bolong.
- Engine gagal dengan aman: pola hook yang tidak bisa ditulis ulang memunculkan error, dan tidak ada yang ditulis untuk JAR tersebut.
