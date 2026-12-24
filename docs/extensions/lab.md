# Extension Kibo dari nol

**Status — demo terpisah.** Kibo Desktop masih menampilkan UI Installed yang session-only. [Rancangan alur Load, schema tampilan dinamis, sinkronisasi state dan runtime](rancangan-runtime.md) adalah desain integrasi. Renderer data-only baru tersedia terpisah di [contoh Extension Views](../../examples/extension_renderer/main.rs) dengan [dokumentasi kontrak](views.md). Demo lab Wasm pada halaman ini juga belum memasang apa pun ke profil Kibo.

**Rekomendasi awal** — pengembang menulis logika Rust dan satu manifest, lalu mendistribusikan satu paket `.kiboext`. Kibo membaca manifest untuk membuat tab native, mengirim event yang didaftarkan ke WebAssembly (Wasm), lalu menggambar hasil dengan Iced. Pengguna paket jadi cukup memiliki Kibo yang kelak menyertakan runtime. Rust hanya dibutuhkan di sisi pembuat paket.

| Saya ingin… | Mulai di sini |
|---|---|
| Mencoba extension dengan tab sendiri | [Tutorial di bawah](#coba-review-counter) |
| Alur Load folder, tab, UI dinamis, state dan integrasi runtime | [Rancangan runtime](rancangan-runtime.md) |
| Mencoba renderer Iced dengan dua extension dan hot reload JSON | [Contoh Extension Views](../../examples/extension_renderer/main.rs) |

## Coba Review Counter

Contoh ini menghitung item yang sudah ditinjau. Pengguna menekan tombol pada tab **Reviews**. Paket tidak meminta izin tambahan. Gambar berikut dihasilkan dari widget Iced dalam tes demo setelah menekan **Add one** dua kali.

![Tab Reviews dengan dua item, tombol Add one, Undo one, dan Reset](tab.png)

### 1. Siapkan proyek

Gunakan Rust stable melalui rustup. Jalankan dari root repositori. Target Wasm cukup dipasang sekali. Untuk demo gunakan kode contoh yang disertakan. Instalasi toolchain dan pengambilan dependensi pertama memerlukan internet jika belum tersedia.

```sh
rustup target add wasm32-unknown-unknown
cd docs/extensions/lab
```

Ada dua proyek terpisah. [counter/Cargo.toml](lab/counter/Cargo.toml) menghasilkan modul `cdylib` dan [Cargo.toml](lab/Cargo.toml) menghasilkan program desktop percobaan. Keduanya punya lockfile sendiri. Tidak perlu Docker, WSL, Node, atau compiler yang dibundel di Kibo.

### 2. Definisikan tampilan dan perilaku

- [counter/manifest.json](lab/counter/manifest.json) menyatakan identitas `local.counter`, nama tab `Reviews`, teks indikator, dan tiga tombol. Pasangan `local.counter` dan `reviews` mengidentifikasi tab. Judul boleh berubah tanpa mengubah ID.
- [counter/src/lib.rs](lab/counter/src/lib.rs) mengekspor `kibo_init` untuk nilai awal dan `kibo_update` untuk mengolah klik. Host mengirim nomor event dan nilai sebelumnya. Modul hanya mengembalikan nilai berikutnya.
- [src/ui.rs](lab/src/ui.rs) milik host. Host memetakan setiap aksi dalam manifest ke tombol Iced. Untuk mengganti teks tombol, pengembang cukup mengubah manifest.

### 3. Build dan kemas

Jalankan perintah berikut dari `docs/extensions/lab`. Contoh mengasumsikan direktori keluaran Cargo standar. Jika memakai `CARGO_TARGET_DIR` khusus, sesuaikan lokasi Wasm dan paket keluaran.

```sh
cargo build --locked --release --target wasm32-unknown-unknown --manifest-path counter/Cargo.toml
cargo run --locked -- pack counter/manifest.json counter/target/wasm32-unknown-unknown/release/counter.wasm target/reviews.kiboext
cargo run --locked -- inspect target/reviews.kiboext
```

`pack` memeriksa kembali byte paket sebelum menulis dan menolak menimpa file. Untuk percobaan berikutnya pilih nama baru. `inspect` menunjukkan identitas, versi, SHA-256, ID dan judul tab serta izin tanpa menjalankan fungsi guest. Digest mengidentifikasi byte yang diperiksa. Asal penerbit tetap perlu diverifikasi terpisah.

### 4. Pasang sementara dan buka tab

```sh
cargo run --locked --features ui -- preview target/reviews.kiboext
```

![Layar pemeriksaan paket sebelum memasang untuk satu sesi](review.png)

1. Periksa identitas dan izin di **Extensions**. Klik **Install for this session**, lalu **Enable**.
2. Klik tab **Reviews** di baris atas. Tab baru memanggil `kibo_init` saat pertama dibuka.
3. Klik **Add one** dua kali. Pindah ke **Extensions** dan kembali ke **Reviews**. Angka tetap 2. **Undo one** menurunkannya menjadi 1, **Reset** mengembalikan 0.
4. Kembali ke **Extensions** lalu **Disable**. Tab hilang dan nilai dibuang. Pilih **Enable** untuk memulai lagi atau **Uninstall** untuk kembali ke layar pemeriksaan.

Host demo memegang satu paket di memori. Menutup jendela mengakhiri sesi. File `.kiboext` tetap ada.

### 5. Uji tanpa membuka jendela

```sh
cargo run --locked -- run target/reviews.kiboext
cargo test --locked --features ui
```

`run` memanggil inisialisasi lalu tiap tombol satu kali sesuai urutan manifest. Hasil standar adalah `0 → 1 → 0 → 0`. Tes UI mengompilasi ulang contoh dari source ke direktori sementara dan menyimulasikan klik pada widget asli. Tes lain memeriksa metadata, ZIP, tipe fungsi, larangan impor, batas hasil, dan konsumsi instruksi.

### 6. Jadikan extension sendiri

Salin folder `counter` tanpa `target`. Ganti ID, nama, dan judul. Misalnya untuk penghitung paket lima item, ganti label tombol pertama menjadi `Add five` dan baris event 1 menjadi `1 => current.saturating_add(5).min(999_999),`. Build dengan path folder baru dan kemas lagi. Jika nama crate diubah dari `counter` menjadi `batch_count`, nama hasil build menjadi `batch_count.wasm`. Setelah dua klik nilainya harus 10. Tes bawaan tetap memeriksa contoh asli.

**Batas percobaan.** Gunakan paket buatan sendiri dalam lab ini. Runtime Wasmi di sini berjalan di proses yang sama dengan demo. Isolasi OS dan penyimpanan lintas sesi belum ada. Contoh ini menampilkan satu panel angka per paket. Renderer deklaratif pada folder tetangga merupakan eksperimen terpisah dan masih perlu diintegrasikan ke Kibo.
