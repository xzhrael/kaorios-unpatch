# kaorios-unpatch

ROM HOS3 CN membawa aplikasi bawaan yang memasang hook di framework Android. kaorios-unpatch melepas hook tersebut, lalu mengemas hasilnya menjadi modul siap-flash yang menjaganya tetap hilang.

Bekerja di Linux, macOS, dan Termux Android. English: [README.md](README.md).

## Di Android: flash dan selesai

Untuk HP yang sudah root, seluruh prosedurnya begini:

1. Unduh ZIP modul dari [halaman releases](https://github.com/xzhrael/kaorios-unpatch/releases) atau buat sendiri (lihat di bawah).
2. Buka aplikasi root manager (Magisk, KernelSU, atau APatch), pilih Modules, install from storage, pilih ZIP-nya.
3. Modul membaca `framework.jar` dan `services.jar` dari ROM yang berjalan, memindainya, dan menampilkan generasi Kaorios yang terdeteksi.
4. Tekan **VOL UP** untuk menerima versi hasil deteksi, atau **VOL DOWN** untuk memilih sendiri. Diam saja 10 detik berarti menerima deteksi.
5. Reboot.

Itu seluruh alurnya. Modul tidak butuh PC, Termux, atau JAR yang diekstrak dulu, dan modul yang di-flash itulah hasil akhirnya: JAR bersih ada di overlay modulnya sendiri, jadi tidak ada lagi yang perlu dipasang sesudahnya. Menghapus modul di manager mengembalikan JAR asli.

Dua batasan yang perlu tahu: pasang modul dari aplikasi manager, bukan dari custom recovery (recovery tidak punya `dalvikvm` yang dijalankan modul), dan HP butuh RAM cukup untuk mem-parsing JAR, yang butuh satu-dua menit di device biasa.

## Membuat ZIP modul

ZIP modul adalah zip biasa dari direktori `module/`:

```bash
cd /path/ke/kaorios-unpatch/module
zip -rX ../Kaorios_Unpatch_v2.0.0.zip . -x '*.git*'
```

`module/unpatcher.dex` adalah unpatcher yang jalan di device, port Java dari engine Python. Build ulang setelah mengubah `scripts/java/Unpatcher.java`:

```bash
scripts/build_unpatcher_dex.sh   # butuh javac + d8 (Android SDK build-tools)
```

Port ini dijaga tetap identik byte-per-byte dengan engine Python; `scripts/test_equivalence.py` mem-patch JAR yang sama dengan keduanya lalu membandingkan hasilnya.

## Masalahnya

ROM HOS3 CN membawa Kaorios-Toolbox (`com.kousei.kaorios`), aplikasi berprivileged yang kelas payload-nya ditanam di `framework.jar` dan `services.jar` ROM. Dari sana ia menjangkau bagian dalam framework:

| Hook | Yang disentuh |
|------|---------------|
| `shouldHideAppListForCaller`, `filterInstallerPackageName` | aplikasi yang muncul di daftar |
| `getSpoofedProperty` | nilai properti sistem |
| `KaoriGetCertificateChain`, `CertificateChainIfNeeded` | certificate chain KeyStore |
| `KaoriGetKeyEntry`, `OnGetKeyEntry` | akses key entry |
| `KaoriFeatureBlock` | pembatasan fitur |

Hook-nya ada di boot classpath. Disable atau uninstall aplikasinya tidak menghapus satu pun.

## Solusinya

kaorios-unpatch membaca JAR, mencari setiap panggilan ke kelas Kaorios, menulis ulang bytecode agar perilaku asli yang berjalan, dan menyembunyikan aplikasinya. Hasilnya modul Magisk/KernelSU/APatch biasa.

```
framework.jar ─► inspect ─► classify ─► rewrite ─► verify ─► module ZIP
services.jar      scan DEX    buang atau  NOP / move   checksum     siap flash
                              patch di                + rescan
                              tempatnya               dexdump
```

Empat bentuk penulisan ulang mencakup semua pola hook yang dideteksi engine:

| Bentuk | Dipakai saat | Efek |
|--------|--------------|------|
| `void-nop` | panggilan tidak mengembalikan apa pun | panggilan jadi NOP |
| `guard-nop` | hook berada di balik guard early-return | seluruh blok guard dihapus |
| `filter-bypass` | hook memfilter atau mengubah nilai | diganti `move` register yang meneruskan nilai asli |
| `bool-false` | hook menjawab pengecekan ya/tidak | diganti `const/4 v, 0` |

JAR sumber tidak pernah dimodifikasi. Semua output masuk ke direktori output.

## Yang dibutuhkan (PC dan Termux)

- Python 3.10 atau lebih baru
- `framework.jar` hasil patch dari ROM; `services.jar` opsional tapi disarankan
- Opsional: Android SDK build-tools dengan `zipalign` dan `dexdump`. Tool mencarinya di `PATH` atau `~/Android/Sdk/build-tools`, dan melewati langkah verifikasi itu kalau tidak ada.

## Di PC

Taruh JAR di satu direktori, lalu jalankan launcher dari mana saja:

```bash
cd /path/ke/workdir
/path/ke/kaorios-unpatch
```

Tool mencetak laporan per-DEX, mendeteksi generasi Kaorios (v1.0.9, v2.0.3+, v2.0.6+), lalu meminta profil. Tekan Enter untuk menerima hasil deteksi. Contoh hasil nyata:

```
[framework.jar]
  - classes.dex (DEX 039): dedicated_kaorios, kaorios_classes=547, hooks=0

[services.jar] tidak ada di direktori kerja (dilewati).

Unpatching using profile v2.0.3+...

Summary:
  framework.jar: 0 hook(s) neutralized, dropped_dex=['classes.dex'], mixed_dex=none

Flashable ZIP:    out/output/Kaorios_Unpatch_v2.0.3plus.zip
```

Periksa hasilnya sebelum flash:

```bash
kaorios-unpatch --inspect --work-dir /path/ke/workdir
```

`--inspect` mencetak laporan yang sama dan tidak menulis apa pun.

## Di Termux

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

## Yang diubah modul di HP

Saat install, modul menghapus APK bawaan, XML permission-nya, dan `libkaoripif.so`, membersihkan package cache dan dalvik-cache framework, serta setelah boot men-disable dan meng-uninstall `com.kousei.kaorios` untuk user 0.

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

Hapus atau disable modul di manager, lalu reboot. Modul mengganti file lewat overlay manager, jadi menghapusnya mengembalikan JAR asli. Tidak ada partisi ROM yang diubah.

## Sebelum flash

Mengganti JAR boot classpath bisa bikin device gagal boot. Untuk alur PC dan Termux, simpan salinan `framework.jar` dan `services.jar` asli dan jalankan `--inspect` ke JAR hasil output sebelum memasang modul. Untuk alur modul, modul memverifikasi hasil patchnya sendiri dan membatalkan install jika verifikasi gagal. Boot pertama setelah flashing lebih lama karena ART meng-kompilasi ulang framework yang diganti.

## Struktur repo

```
kaorios-unpatch           Entry point (PC dan Termux)
build_module.sh           Wrapper bash untuk CLI
scripts/
  kaorios_unpatch_cli.py  CLI interaktif, pengemasan, dan exit code
  unpatch_engine.py       Unpatcher bytecode (void-nop, guard-nop, filter-bypass, bool-false)
  dex_inspector.py        Parser DEX dan detektor hook Kaorios
  unpatch_kaorios.py      Script lama berbasis offset v2.0.4.0, disimpan sebagai referensi
  java/Unpatcher.java     Port Java dari engine, jalan di device via dalvikvm
  build_unpatcher_dex.sh  Mengompilasi port Java menjadi module/unpatcher.dex
  test_equivalence.py     Membuktikan port Java identik dengan engine Python
module/                   Template modul Magisk; JAR dipatch ke dalamnya saat install
kaori/                    Materi referensi per versi toolbox (template, DEX payload, APK)
```

## Catatan

- DEX yang isinya hanya kelas payload Kaorios dibuang, dan DEX yang tersisa dinomori ulang secara berurutan supaya ART tidak menemui nomor yang bolong.
- Engine gagal dengan aman: pola hook yang tidak bisa ditulis ulang memunculkan error, dan tidak ada yang ditulis untuk JAR tersebut.
- Modul tidak menyentuh JAR asli di partisi. Overlay hanya berlaku selama modul aktif, jadi update ROM yang mengganti JAR cukup ditanggani dengan flash ulang modul.
