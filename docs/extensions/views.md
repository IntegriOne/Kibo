# Extension Views — eksperimen UI dinamis

**Status — eksperimen standalone.** `examples/extension_renderer` adalah aplikasi contoh Iced yang merender tampilan dari `manifest.json` bertipe `kibo:lab/views@1`. Aplikasi ini membaca data JSON saja: tidak menjalankan Wasm, tidak memulai worker, tidak membuka jaringan, dan tidak menulis profil Kibo. Kontrak ini terpisah dari `kibo:ui/number-panel@1` yang dipakai runtime extension di `src/extensions/`.

## Menjalankan

Dari root repositori:

```powershell
cargo run --frozen --example extension_renderer -- examples/extensions/reading-room examples/extensions/workshop
```

- **Load folder** membuka pemilih direktori dan memuat `manifest.json` dari folder yang dipilih.
- **Auto preview** (awal aktif) memeriksa ulang folder extension yang sedang aktif setiap detik. Perubahan yang valid mengganti seluruh pohon tampilan; perubahan yang gagal mempertahankan UI terakhir yang valid dan menampilkan pesan error.
- **Reload** memvalidasi ulang file secara manual. **Remove** hanya menghapus extension dari sesi ini dan tidak menyentuh file pengguna.
- **Dark/Light** mengganti tema. Split dua kolom menjadi tumpukan vertikal saat lebar konten di bawah 680 piksel (sekitar lebar jendela di bawah 728 piksel untuk node akar).

Tes headless dan tangkapan layar opsional:

```powershell
cargo test --frozen --example extension_renderer
$env:KIBO_VIEW_SCREENSHOTS = '1'
cargo test --frozen --example extension_renderer
```

Tangkapan layar disimpan di `target/extension-views/`.

## Kontrak `kibo:lab/views@1`

Manifest adalah objek JSON ketat: kunci duplikat pada tingkat mana pun, bidang asing, tipe salah, data setelah objek, dan teks kontrol/bidi ditolak.

```json
{
  "format": 1,
  "api": "kibo:lab/views@1",
  "id": "local.contoh",
  "name": "Contoh",
  "version": "1.0.0",
  "permissions": [],
  "tab": {
    "id": "utama",
    "title": "Contoh",
    "views": [
      { "id": "halaman", "title": "Halaman", "root": { "type": "text", "value": "Halo" } }
    ]
  }
}
```

### Batas validasi

- Ukuran `manifest.json` maksimal 128 KiB. `folder` dan `manifest.json` harus file/direktori lokal biasa, bukan symlink atau reparse point.
- `id` berbentuk `local.<slug>`; slug maksimal 40 karakter, diawali huruf kecil, lalu huruf kecil/angka/`-`. `tab.id` dan ID view memakai aturan slug yang sama.
- `name`, `tab.title`, judul view, label, dan judul panel maksimal 80 byte, tanpa spasi di awal/akhir dan tanpa karakter kontrol, pemisah baris, atau penanda bidi. `tab.title` tidak boleh sama dengan `Extensions` tanpa memandang huruf besar/kecil.
- `version` harus tiga angka desimal tanpa nol di depan dan muat dalam `u32`.
- `permissions` wajib array kosong. `views` berisi 1–8 halaman dengan ID dan judul unik.
- Total 128 node per extension (gabungan semua halaman) dan kedalaman maksimal 8 tingkat.
- ID kontrol unik dalam satu halaman. Setiap referensi `when`, `preview`, `progress`, dan aksi harus menunjuk kontrol bertipe cocok di halaman yang sama; `open` harus menunjuk view yang ada.

### Komponen

| `type` | Bidang | Keterangan |
|---|---|---|
| `column`, `row`, `split` | `children` | `split` wajib dua anak; pada lebar sempit menjadi tumpukan |
| `panel` | `title`, `children` | Kartu berjudul |
| `when` | `target`, `equals?`, `children` | Tampil bila checkbox `target` aktif, atau select `target` sama dengan `equals` |
| `text` | `value`, `style?` (`heading`/`body`/`caption`) | Teks biasa maksimal 2048 byte |
| `divider` | — | Garis pemisah |
| `markdown` | `value` | Maksimal 8 KiB, 128 baris, 1024 byte per baris; link eksternal diblokir |
| `button` | `id`, `label`, `action` | Aksi: `open {view}`, `adjust {target, by}`, `clear {target}`, `toggle {target}` |
| `input` | `id`, `label`, `value?` | Maksimal 256 byte; nilai lokal dipakai untuk `preview` Markdown |
| `preview` | `target` | Merender ulang Markdown dari `input` target |
| `select` | `id`, `label`, `options`, `value` | 1–20 opsi unik; hanya opsi terdaftar yang diterima |
| `checkbox` | `id`, `label`, `checked?` | Boolean |
| `number` | `id`, `label`, `value`, `max` | `max` 1–999.999; nilai dibatasi 0–`max` |
| `progress` | `target` | Indikator dari `number` target |
| `table` | `id`, `columns`, `rows` | 1–8 kolom, maksimal 500 baris; sel teks maksimal 256 byte; filter semua kolom, urut per kolom, 5 baris per halaman |

## Perilaku interaksi

- State edit (input, checkbox, select, number, filter/urut/halaman tabel) disimpan per halaman dan per extension. ID yang sama di extension atau halaman berbeda tidak saling menimpa.
- Node yang tersembunyi oleh `when` tidak menempati ruang di `row` maupun `split` dan nilainya tidak dapat diubah lewat edit langsung maupun aksi tombol (`clear`, `toggle`, `adjust`). Nilai lama tetap dipertahankan dan tampil lagi bila kondisi kembali benar.
- Setelah hot reload, nilai hanya dipindahkan bila ID kontrol dan jenisnya masih cocok (opsi select masih ada, nilai number masih dalam rentang, kolom tabel sama). Halaman aktif dicari berdasarkan ID view; bila hilang, kembali ke halaman pertama.
- Setiap load/reload yang diterima menghasilkan `generation` baru. Hasil picker atau reload yang terlambat untuk generation lama diabaikan; menghapus extension saat reload membatalkan hasil reload tersebut.
- Reload menolak perubahan folder, `id` extension, atau `tab.id`. Judul tab boleh berubah selama tidak bentrok dengan extension lain. Jika validasi gagal, tab, UI, dan nilai lama tetap dipakai.
- Maksimal 8 extension dalam satu sesi. Error folder saat startup dipertahankan meski folder lain berhasil dimuat.

## Batas dan hubungan ke runtime

Eksperimen ini membuktikan renderer deklaratif, validasi manifest, state per route, dan hot reload di proses terpisah. Ia belum terhubung ke UI utama Kibo, registry runtime, worker `src/extensions/`, atau persistensi profil. Paket `.kiboext` dan Wasm dibahas terpisah di [lab.md](lab.md); rancangan integrasi ada di [rancangan-runtime.md](rancangan-runtime.md).
