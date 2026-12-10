# kaorios-unpatch

Beberapa port ROM membawa aplikasi bawaan yang memasang hook di framework Android. kaorios-unpatch melepas hook tersebut, lalu mengemas hasilnya menjadi modul siap-flash yang menjaganya tetap hilang.

English: [README.md](README.md).

## Steps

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

## Yang diubah modul di HP

Saat install, modul menghapus APK bawaan, XML permission-nya, dan `libkaoripif.so`, membersihkan package cache dan dalvik-cache framework, serta setelah boot men-disable dan meng-uninstall `com.kousei.kaorios` untuk user 0.

## Rollback

Hapus atau disable modul di manager, lalu reboot. Modul mengganti file lewat overlay manager, jadi menghapusnya mengembalikan JAR asli. Tidak ada partisi ROM yang diubah.

## Catatan

DWYOR.
