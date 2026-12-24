# Rancangan runtime extension Kibo

**Status usulan untuk ditinjau · 23 Desember 2026 · Kibo Desktop, Rust dan Iced**

## Dari folder ke tab dalam satu menit

**Tujuan pengguna** — unduh atau buat satu folder, pilih lewat **Extensions → Installed → Add → Select folder…**, periksa ringkasan, lalu klik **Load**. Setelah inisialisasi berhasil, Kibo menampilkan tab baru di baris utama. Contoh di dokumen ini memakai tab **Reviews**. Pengguna yang menerima folder siap pakai cukup memiliki Kibo.

**Batas hari ini** — [UI yang sudah ada](README.md) berhenti di **Add folder**. Daftar jalur berlaku selama sesi. Kibo belum membaca manifest, memulai worker, membuat tab milik extension, atau memulihkan extension saat startup. [Guest Wasm](../../src/extensions/guest.rs) dan [contoh Rust](../../examples/extensions/review-counter/src/lib.rs) tersedia terpisah. Seluruh perilaku di bawah yang disebut *target* atau *usulan* masih perlu diimplementasikan.

| Yang perlu diputuskan | Rekomendasi |
|---|---|
| Apa yang dipilih? | Tepat satu direktori yang berisi `manifest.json` dan `module.wasm` di tingkat teratas. |
| Apa arti Add? | Membuka pemilih folder. Pemilihan dan pemeriksaan belum mengaktifkan kode. |
| Apa arti Load? | Mengizinkan satu salinan byte yang telah ditinjau untuk dijalankan. Tab terbit setelah worker mengembalikan hasil awal yang valid. |
| Apakah perlu instalasi? | Load bekerja langsung dari folder. Pilihan **Remember this folder** menyimpan referensi untuk kunjungan berikutnya. |
| Apakah perlu Rust? | Hanya untuk membangun dari source. Folder jadi bisa dibuka tanpa Cargo, Docker, atau WSL. |
| Apakah perubahan file langsung berlaku? | Perubahan menunggu **Reload**. Kode yang sedang aktif tetap memakai salinan yang sama. |
| Apakah folder otomatis dipindai? | Tidak. **Extension folder** adalah titik awal dialog. Kibo hanya memproses folder yang pengguna pilih atau ingat secara eksplisit. |
| Apa isi instalasi baru? | Daftar kosong, tanpa extension contoh aktif atau katalog bawaan. |

### Contoh konkret

```text
D:\KiboExtensions\
└── review-counter\            ← pilih folder ini
    ├── manifest.json
    └── module.wasm
```

1. Pengguna memilih `review-counter`. Dialog menampilkan **Review Counter 1.0.0**, ID `local.counter`, tab **Reviews**, API `kibo:ui/number-panel@1`, izin tambahan **None**, asal lokal dan sidik SHA-256. Sediakan tombol salin untuk sidik lengkap.
2. Pengguna menekan **Load**. Kibo menampilkan **Loading…** pada satu baris. Tombol **Cancel** tetap dapat dipakai. UI tidak boleh menunggu proses secara sinkron.
3. Worker memvalidasi Wasm lalu menjalankan `kibo_init()`. Jika hasilnya `0`, Kibo menandai **Loaded**, mendaftarkan dan membuka **Reviews**. Jika gagal, tampilkan penyebab di **Errors** dan tombol **Retry**. Jangan tinggalkan tab kosong.
4. Dua klik **Add one** menghasilkan `2`. Pindah ke **Extensions** lalu kembali ke **Reviews** mempertahankan angka. **Undo one** menghasilkan `1` dan **Reset** menghasilkan `0`.
5. **Disable** menutup tab dan worker, tetapi baris tetap ada. **Remove** juga menghapus referensi yang diingat. Keduanya membiarkan folder asli utuh.

```mermaid
flowchart TD
    A["Installed · Add"] --> B["Pilih folder"]
    B --> C{"Isi folder"}
    C -->|Manifest dan Wasm| D["Baca salinan terbatas dan tampilkan ringkasan"]
    C -->|Hanya source| E["Tampilkan cara build untuk pengembang"]
    C -->|Tidak cocok| F["Jelaskan berkas yang kurang atau salah"]
    E --> B
    F --> B
    D --> G{"Pengguna memilih Load?"}
    G -->|Batal| H["Buang calon extension"]
    G -->|Ya| I["Mulai worker khusus"]
    I --> J{"Validasi dan init berhasil?"}
    J -->|Ya| K["Publikasikan tab Reviews"]
    J -->|Tidak| L["Errors dan Retry"]
```

**Panduan baca** · [Acuan Open Suite](#1-acuan-open-suite) · [Folder dan build](#2-folder-dan-build) · [Manifest dan API](#3-manifest-dan-api) · [Runtime](#4-runtime-dan-komunikasi) · [Tab](#5-tab-dan-navigasi) · [Siklus hidup](#6-siklus-hidup-dan-pemulihan) · [Penyimpanan](#7-penyimpanan-dan-startup) · [Tahap dan tes](#8-tahap-implementasi-dan-pengujian) · [Riset](#9-dasar-keputusan)

## 1. Acuan Open Suite

Saya menelusuri source Java di `../open-suite` revisi `aefc63b`. Semua jalur Java berikut relatif terhadap `src/opensuite/`. **Open Suite memilih file** `.jar`, `.py`, atau `.rb`. Folder Java pada Settings hanya menambah pustaka JAR ke classpath. Dukungan memilih folder sebagai satu unit extension adalah keputusan desain khusus Kibo.

| Langkah | Implementasi Open Suite | Padanan yang dirancang untuk Kibo |
|---|---|---|
| Mulai aplikasi | `ui/Bootstrap.java:12–16,33` membuat `ExtensionLoader` milik shell. `ui/Main.java:151–155` memanggil `reloadOnStartup`. | Satu manager per sesi aplikasi. Membuka dan menutup halaman Installed tidak membuat ulang worker. |
| Kelola | `extensions/ExtensionsTool.java` menyusun enam subtab. `InstalledPanel.java:48–78,114–120` meneruskan interaksi ke loader. | Pertahankan [enam halaman Iced](../../src/iced_ui/extensions.rs) yang sudah jadi dan ganti sumber data daftar secara bertahap. |
| Tambah | `extensions/LoadExtensionDialog.java:19–76` meminta jenis, file dan tujuan output. `InstalledPanel.java:62–67` menyampaikan jenis, file dan pilihan muat ulang ke loader. | Gunakan picker folder yang sudah ada. Baca manifest untuk mendapatkan nama, API dan kontribusi tab. Tujuan output eksternal tetap nonaktif pada v1. |
| Identitas | `extensions/ExtensionLoader.java:117–155,493–528` mengenali file yang sama, menyimpan jenis, path dan auto-reload di `extensions.tsv`, lalu menjadwalkan load. | Bedakan lokasi, ID stabil, versi, dan hash isi. Ingat folder hanya jika pengguna mengaktifkan opsi itu. |
| Penemuan kode | `ExtensionLoader.java:240–280,546–584,610–625` memilih runtime skrip atau mencari `ToolModule` di dalam JAR. | Selalu gunakan `module.wasm` dalam folder terpilih. Tolak manifest yang mencoba memilih executable atau lokasi lain. |
| Aktivasi | `core/ToolModule.java:27–68` mendefinisikan kontrak. `ExtensionLoader.java:283–335` membaca nama, menjalankan init, memeriksa deklarasi UI, memulihkan state, lalu menyerahkan `GuardedModule`. | Worker memeriksa kontrak Wasm lalu menjalankan init. Host membuat widget Iced dari data yang telah divalidasi. |
| Tampilkan | `ui/ToolHost.java:15–28` dan `ui/SuiteFrame.java:368–425` menambahkan atau menarik modul, tab, dan entri menu pada thread UI. | Satu perubahan state di `App::update` menerbitkan tab, menu View dan entri palet secara bersamaan. |
| Hentikan | `ExtensionLoader.java:157–183,366–425,448–489` memisahkan disable dan remove, melepas registrasi dan menandai pekerjaan yang macet. | Cabut rute event lebih dulu. Tutup worker dengan tenggat. Pertahankan baris yang gagal beserta alasannya. |

**Hal yang perlu dipertahankan** — UI Kibo tidak bergantung pada worker untuk membuka daftar, melihat status, atau melakukan Remove. Tidak ada data contoh yang otomatis ditambahkan. Berpindah proyek mempertahankan pilihan folder pada [`App::replace`](../../src/iced_ui/files.rs).

## 2. Folder dan build

### Struktur proyek pengembang

```text
examples/extensions/review-counter/
├── Cargo.toml       proyek Rust terpisah, crate-type cdylib
├── Cargo.lock
├── manifest.json    metadata dan definisi tab
└── src/
    └── lib.rs       logika extension
```

[Contoh source](../../examples/extensions/review-counter/Cargo.toml) dapat dibangun sekarang. Pengembang menjalankan build hanya pada source yang ia percayai. Saat didistribusikan, cukup salin manifest dan modul hasil build ke satu folder. Nama direktori bebas dan tidak menjadi identitas extension.

### Build yang dapat diulang

Pasang target sekali dengan `rustup target add wasm32-unknown-unknown`. Jalankan dari root repositori. Contoh membuat direktori keluaran baru agar tidak menimpa folder yang sedang dipakai. Jika direktori sudah ada, pilih nama keluaran baru.

**Windows PowerShell**

```powershell
cargo build --locked --manifest-path examples/extensions/review-counter/Cargo.toml --release --target wasm32-unknown-unknown --target-dir target/kibo-ext-guide/build
if ($LASTEXITCODE -ne 0) { throw 'Build gagal' }
$folder = 'target/kibo-ext-guide/review-counter'
New-Item -ItemType Directory -Path $folder -ErrorAction Stop | Out-Null
Copy-Item -LiteralPath examples/extensions/review-counter/manifest.json -Destination $folder
Copy-Item -LiteralPath target/kibo-ext-guide/build/wasm32-unknown-unknown/release/counter.wasm -Destination "$folder/module.wasm"
Get-ChildItem -LiteralPath $folder
```

**Linux dan macOS**

```sh
set -eu
cargo build --locked --manifest-path examples/extensions/review-counter/Cargo.toml \
  --release --target wasm32-unknown-unknown --target-dir target/kibo-ext-guide/build
folder=target/kibo-ext-guide/review-counter
mkdir "$folder"
cp examples/extensions/review-counter/manifest.json "$folder/"
cp target/kibo-ext-guide/build/wasm32-unknown-unknown/release/counter.wasm "$folder/module.wasm"
ls -l "$folder"
```

**Hasil yang diharapkan** — `target/kibo-ext-guide/review-counter/` berisi tepat dua file. Pilih folder tersebut pada UI. Nama `counter.wasm` berasal dari nama crate dan sengaja diubah menjadi `module.wasm` saat menyiapkan folder. Contoh PowerShell sudah menghasilkan kedua berkas di Windows. Tidak ada uji native Linux atau macOS pada tahap ini.

### Cara host mengklasifikasikan folder

| Isi direktori terpilih | Respons dialog yang diusulkan |
|---|---|
| `manifest.json` dan `module.wasm` | Periksa kedua file. Tampilkan ringkasan. Izinkan Load jika cocok. |
| Manifest, Wasm, dan source sekaligus | Baca dua file standar saja. Beri tahu bahwa perubahan source memerlukan build ulang. |
| Manifest, `Cargo.toml` dan `src/lib.rs` tanpa Wasm | Tampilkan **Source project · Build required** dan petunjuk di atas. Tombol Load tetap nonaktif. |
| Hanya `module.wasm` | Tampilkan **Missing manifest.json**. Tidak menebak nama, API, atau izin. |
| Direktori induk berisi beberapa extension | Minta pengguna memilih satu subdirektori. Jangan menjalankan penelusuran rekursif. |
| File tidak dapat dibaca, bukan file biasa, terlalu besar, atau berupa tautan | Sebut nama file dan masalah spesifik. Tawarkan **Choose another folder**. |

Pemilihan folder tidak boleh otomatis memanggil Cargo. [Build script Cargo](https://doc.rust-lang.org/cargo/reference/build-scripts.html) dan [procedural macro Rust](https://doc.rust-lang.org/reference/procedural-macros.html) dapat menjalankan kode di komputer pembuat saat kompilasi. [`--locked`](https://doc.rust-lang.org/cargo/commands/cargo-build.html) menjaga resolusi dependensi. Opsi itu tidak membatasi izin proses. Jika kelak ada **Build from source**, sediakan alur pengembang terpisah, persetujuan eksplisit dan build terisolasi. Target [`wasm32-unknown-unknown`](https://doc.rust-lang.org/rustc/platform-support/wasm32-unknown-unknown.html) dipilih agar pengguna akhir cukup menerima satu modul portabel.

## 3. Manifest dan API

### Kontrak folder v1 yang diusulkan

Contoh di bawah sama dengan [manifest proyek Review Counter](../../examples/extensions/review-counter/manifest.json). Bagian `tab` menjawab apa yang perlu digambar. Modul Wasm menjawab bagaimana nilai berubah ketika pengguna berinteraksi.

```json
{
  "format": 1,
  "api": "kibo:ui/number-panel@1",
  "id": "local.counter",
  "name": "Review Counter",
  "version": "1.0.0",
  "permissions": [],
  "tab": {
    "id": "reviews",
    "title": "Reviews",
    "label": "Items reviewed",
    "actions": [
      { "event": 1, "label": "Add one" },
      { "event": 2, "label": "Undo one" },
      { "event": 3, "label": "Reset" }
    ]
  }
}
```

| Bidang wajib | Pemeriksaan sebelum Load |
|---|---|
| `format` | Bilangan bulat `1` untuk skema JSON ini. |
| `api` | Harus persis `kibo:ui/number-panel@1`. Ini nama kontrak internal Kibo. Belum ada parser WIT atau dukungan Component Model. |
| `id` | Awalan literal `local.` diikuti slug yang sesuai `^[a-z][a-z0-9-]{0,39}$`. Hanya satu baris per ID. |
| `version` | Tiga bilangan desimal `major.minor.patch` tanpa tanda, awalan nol berlebih, sufiks atau metadata. Setiap bagian muat dalam `u32`. |
| `name`, `tab.title`, `tab.label`, `actions[].label` | Teks UTF-8 1–48 byte setelah dipangkas. Tolak karakter kontrol, pemisah baris dan karakter pengarah teks dua arah. Tampilkan sebagai teks biasa. |
| `permissions` | Harus berupa array kosong. Izin asing membuat manifest ditolak. |
| `tab.id` | Satu slug dengan aturan di atas tanpa awalan `local.`. Kunci tab di host adalah pasangan `(id, tab.id)`. |
| `tab.title` | Harus bisa dibedakan dari nama tab bawaan dan tab extension lain. Bandingkan setelah memangkas, normalisasi Unicode dan pelipatan huruf. Periksa lagi ketika menerbitkan tab. |
| `tab.actions` | Satu hingga empat tombol berurutan. Tiap aksi punya `event` unik bernilai bulat 1–255 dan `label`. |

Gunakan parser bertipe yang menolak kunci berulang pada setiap tingkat, properti asing, tipe salah dan data tambahan setelah objek. Jangan melewati kamus JSON yang menghilangkan duplikat sebelum pemeriksaan. Tampilkan lokasi kesalahan, misalnya `tab.actions[1].event`. Folder tidak dapat memilih nama executable, jalur modul, skrip instalasi atau argumen proses.

**Versi memiliki tiga arti berbeda.** `format` mengatur struktur manifest. `api` menentukan fungsi dan data yang dikenali host. `version` mengidentifikasi rilis pembuat. Mengganti judul atau memperbaiki logika cukup menghasilkan rilis baru dengan sidik baru. Mengubah arti parameter, bentuk hasil atau hak akses membutuhkan kontrak API baru. Karena pembaca v1 menolak properti asing, penambahan bidang JSON memerlukan format yang didukung kedua pihak. Jika tidak cocok, tampilkan versi yang ditemukan dan yang didukung. Hindari mencoba versi lain secara diam-diam.

### API yang benar-benar ada di modul contoh

| Panggilan Wasm | Pemanggil dan waktu | Hasil pada Review Counter |
|---|---|---|
| `kibo_init() -> i32` | Worker sekali sebelum tab dipublikasikan pada setiap aktivasi | `0` |
| `kibo_update(event: i32, current: i32) -> i32` | Worker setelah host memastikan event terdaftar dan nilai saat ini sah | `1` menambah satu, `2` mengurangi satu, `3` mereset. Nilai selalu antara `0` dan `999999`. |

[Implementasi Rust](../../examples/extensions/review-counter/src/lib.rs) memakai `extern "C"` dan `#[unsafe(no_mangle)]` agar nama ekspor sesuai dengan kontrak. Setiap ekspor harus unik. Lihat [Rust 2024 tentang atribut unsafe](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-attributes.html) dan [RFC 1510 tentang cdylib](https://rust-lang.github.io/rfcs/1510-cdylib.html). Pengembang tidak perlu menautkan Iced, Kibo atau versi Rust yang sama dengan host. Hasil kompilasi tetap harus lolos validator Wasm milik host.

[`Guest::validate` dan `Guest::call`](../../src/extensions/guest.rs) sudah menyediakan dua bagian kecil dari kontrak.

- Validasi menolak section `start`, semua import termasuk WASI, serta ekspor wajib yang hilang atau salah tipe. Ekspor tambahan tidak otomatis menjadi API. Host hanya memanggil dua fungsi yang dikenalnya.
- Setiap panggilan membuat instance baru. Worker boleh menyimpan modul terkompilasi. Host menyimpan nilai terakhir yang sah. Variabel global guest tidak bertahan antarklik.
- Batas yang sudah ada per panggilan adalah 100.000 unit fuel, satu memori linear maksimal 2 MiB, satu tabel maksimal 256 elemen dan hasil 0–999.999. Angka fuel mengikuti cara Wasmi menghitung biaya operasi. Batas ini tidak mencakup seluruh memori proses atau waktu kompilasi. Lihat [konfigurasi Wasmi](https://docs.rs/wasmi/latest/wasmi/struct.Config.html) dan [batas store](https://docs.rs/wasmi/latest/wasmi/struct.StoreLimitsBuilder.html).
- Validasi manifest, kecocokan event dengan tombol, hubungan worker dengan tab dan pemeriksaan hasil di sisi host masih perlu dibuat. `Guest::call` sendiri tidak mengetahui isi manifest.

### Apa yang boleh dilakukan extension

| Kemampuan | v1 yang diusulkan | Jalur pengembangan |
|---|---|---|
| Mendaftarkan tab | Satu panel angka dan tombol deklaratif. Host memiliki widget, tema dan navigasi. | Definisikan kontrak panel teks, form dan tabel dengan batas panjang, baris dan ukuran pesan masing-masing. |
| Mengubah tampilan | Kembalikan satu nilai setelah init atau klik. | Event dan hasil bertipe. Pertimbangkan [WIT](https://component-model.bytecodealliance.org/design/wit.html) bila data majemuk diperlukan. Uji dukungan runtime terlebih dahulu. |
| Output dan Errors | Host menulis status, durasi, kode kesalahan dan saran. | Tambahkan API log terbatas bila ada kebutuhan. Batasi frekuensi, panjang dan retensi. |
| Menyimpan data | Nilai hidup selama tab aktif, termasuk saat pengguna membuka halaman lain. | Pisahkan penyimpanan per ID dengan kuota, persetujuan dan opsi hapus data. |
| Mengakses sistem | Tidak ada import, callback Iced, akses proyek, jaringan, berkas, proses, clipboard atau kredensial yang diberikan kepada guest. | Setiap kemampuan baru memerlukan kontrak tersendiri, daftar operasi terbatas, pemeriksaan host dan persetujuan ulang. |

**Bentuk SDK Rust berikutnya.** Mulai dengan contoh kecil yang bisa dibangun sendiri. Untuk SDK publik, gunakan tipe terpisah `ExtensionId`, `TabId`, `EventId` dan `PanelValue` dengan konstruktor tervalidasi. Pisahkan tipe internal Wasmi/Iced dari API pengembang. Setiap operasi yang dapat gagal perlu contoh, jenis error dan cara pemulihan. Panduan [type safety](https://rust-lang.github.io/api-guidelines/type-safety.html), [interoperability](https://rust-lang.github.io/api-guidelines/interoperability.html), [dependability](https://rust-lang.github.io/api-guidelines/dependability.html) dan [future proofing](https://rust-lang.github.io/api-guidelines/future-proofing.html) menjelaskan pertimbangan desain tersebut.

## 4. Runtime dan komunikasi

### Siapa mengerjakan apa

```mermaid
sequenceDiagram
    actor User as Pengguna
    participant UI as Iced
    participant IO as Pembaca folder
    participant S as Supervisor
    participant W as Worker Kibo
    User->>UI: Add dan pilih review-counter
    UI->>IO: Inspect(ticket, folder)
    IO-->>UI: Snapshot tervalidasi dan ringkasan
    User->>UI: Load pada ringkasan itu
    UI->>S: Activate(id, generation, snapshot)
    S->>W: Mulai proses lalu Hello dan Load
    W->>W: Periksa ABI dan jalankan kibo_init
    alt Hasil awal valid dan masih ditunggu
        W-->>S: Ready(value=0)
        S-->>UI: Activated(id, generation, 0)
        UI-->>User: Loaded dan buka Reviews
        User->>UI: Add one
        UI->>S: Update(event=1, current=0)
        S->>W: Update dengan nomor permintaan
        W-->>S: Value(1)
        S-->>UI: Perubahan terverifikasi
        UI-->>User: Items reviewed 1
    else Gagal, batal, atau kedaluwarsa
        S->>W: Hentikan dan tunggu proses selesai
        S-->>UI: Gagal atau dibatalkan tanpa tab baru
    end
```

### Mulai dari dua file yang sudah dipilih

1. **Pilih.** Lanjutkan pola `picker_id` pada [event picker](../../src/iced_ui/extensions.rs). Setiap pemilihan, pembatalan atau penutupan dialog membatalkan tiket pemeriksaan sebelumnya. Hasil yang terlambat tidak boleh mengubah dialog baru. Batasi jumlah pembacaan bersamaan.
2. **Buka.** Jalankan I/O di luar thread Iced melalui [`spawn_blocking_managed(ThreadClass::Io, …)`](../../src/core/resource_pool.rs). Terima direktori lokal. Buka kedua nama tetap relatif ke handle direktori yang dipilih dengan pemeriksaan tipe dan identitas file. Tolak symlink, junction, reparse point yang mengalihkan lokasi, file khusus dan jalur yang keluar dari direktori. Bandingkan identitas direktori untuk mengenali alias. [`canonicalize`](https://doc.rust-lang.org/std/fs/fn.canonicalize.html) membantu menampilkan lokasi, tetapi hasil pemeriksaan path dapat kedaluwarsa sebelum file dibuka. Jika pemeriksaan handle tidak tersedia, kembalikan kesalahan yang jelas.
3. **Baca terbatas.** Usulan awal maksimal 16 KiB untuk `manifest.json` dan 1 MiB untuk `module.wasm`. Baca paling banyak batas + 1 byte dan tolak kelebihan. Periksa kembali metadata dan identitas kedua handle jika terjadi perubahan selama pembacaan. Minta pengguna mencoba lagi bila hasilnya meragukan. Pembatalan membuang hasil tugas yang telanjur berjalan karena [operasi blocking yang telah dimulai](https://docs.rs/tokio/latest/tokio/task/fn.spawn_blocking.html) bisa tetap berjalan.
4. **Tinjau.** Parse manifest, periksa header Wasm dan konflik ID. Simpan byte mentah dalam snapshot imutabel yang dapat dibagi dengan `Arc`. Tampilkan nama, versi, asal, API, tab, izin dan sidik dari snapshot itu. Jangan instansiasi Wasm atau memanggil Cargo. Pemeriksaan ABI penuh dilakukan di worker setelah persetujuan.
5. **Aktifkan.** Ketika Load diklik, cocokkan tiket, ID, status dan sidik dengan objek yang sedang ditampilkan. Kirim byte snapshot ke worker. Jangan membuka ulang file berdasarkan path. Bila pengguna mengedit file setelah pemeriksaan, **Reload** akan memeriksa salinan baru.
6. **Konfirmasi.** Setelah `Ready`, cocokkan kembali ID, generasi, nomor permintaan, kepemilikan proses dan rentang nilai. Hanya hasil yang masih berlaku boleh menerbitkan tab dan mencatat persetujuan.

### Sidik persetujuan

Gunakan SHA-256 dari gabungan byte berikut dengan urutan tetap. `NUL` adalah satu byte nol. `u64le` adalah bilangan 8 byte little-endian. Panjang menghitung byte mentah, termasuk akhir baris. Nama folder diperiksa terpisah.

```text
ASCII("kibo:folder:v1") || NUL ||
u64le(panjang manifest) || manifest ||
u64le(panjang wasm)     || wasm
```

Contoh hitung lokal di Windows, `rustc 1.100.1`. Ini data uji untuk implementasi berikutnya. Perubahan line ending atau kompilator dapat mengubah sidik.

```text
manifest.json 388 97ae41c546395a8cd3c1511af9eb0fbc172eb8b6ae2da4462801cb62ce126754
module.wasm 180 d53dba295e47122aadd982ddf288a93a7aa61ae417d2e0f5c3e2072ab3036747
snapshot 599 df34e0f2988a04f91677ae7ef15b9c42f24904b71c71c2dce2a71cf3ef1bcbf8
```

Kolom di atas berturut-turut menunjukkan objek, panjang byte dan SHA-256. Perubahan satu byte pada manifest pun memerlukan peninjauan baru. Sidik menyatakan kecocokan isi. Identitas penerbit perlu diverifikasi melalui mekanisme lain.

### Menjalankan worker

**Usulan** — satu proses anak per extension aktif. Kibo menjalankan salinan executable Kibo yang terpasang melalui jalur tepercaya, dengan argumen tetap `--extension-worker`. Gunakan direktori kerja milik host, lingkungan minimum dan pipe privat. Jangan menjalankan file yang ditunjuk manifest. Worker tidak perlu menerima lokasi folder, profil, isi proyek atau token pengguna.

Draf titik masuk berikut disimpan untuk tahap implementasi di awal [`main`](../../src/iced_ui/main.rs). Fungsi `worker_main` belum tersedia. Pasang blok ini hanya bersama implementasi worker dan tes dispatch, sebelum Iced, pengaturan dan thread aplikasi dimulai.

```rust
if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--extension-worker")) {
    std::process::exit(kibo::extensions::worker_main());
}
```

**Pembagian tugas.** Supervisor asinkron memiliki handle proses, batas waktu dan antrean. Satu worker menyimpan satu `Guest` hasil validasi. UI menerima pesan Iced bertipe melalui `Task` atau `Subscription` tanpa menunggu pipe di fungsi `view` atau `update`. Worker berhenti bila input host ditutup. Di Windows, uji executable GUI terpasang dengan pipe eksplisit dan tanpa jendela konsol kedua.

### Protokol internal v1

Gunakan stdin dan stdout untuk protokol saja. Satu frame kontrol berisi `u32le(panjang JSON)` lalu JSON UTF-8 sebanyak panjang tersebut, 1–16 KiB. Setelah frame `Load` saja, baca tepat `wasm_len` byte biner, 1–1.048.576 byte. Validasi panjang sebelum alokasi. Terapkan tenggat sampai seluruh frame selesai. Akhiran baris tidak memisahkan pesan.

| Urutan | Pengirim | Pesan dan respons |
|---|---|---|
| 1 | Host | `Hello` membawa `protocol=1`, ID, generasi dan nomor permintaan. Worker menjawab `HelloAck` dengan versi yang sama atau berhenti. |
| 2 | Host | `Load` membawa API, daftar event, `wasm_len` dan SHA-256 modul, disusul byte Wasm. Worker mencocokkan byte, memvalidasi kontrak, menjalankan init dan menjawab `Ready` dengan nilai awal atau `Error`. |
| 3 | Host | `Update` membawa event yang terdaftar dan nilai saat ini. Worker memeriksa keduanya sebelum memanggil guest. Balasan `Value` atau `Error`. |
| 4 | Host | `Shutdown` meminta worker melepas modul, mengirim `Stopped` dan keluar. Supervisor tetap memeriksa status keluar proses. |

Semua frame membawa `protocol`, `type`, `id`, `generation` dan `request_id`. Nomor generasi unik sepanjang sesi, termasuk setelah Remove lalu Add ulang. Nomor permintaan naik monoton dalam satu generasi. Setiap respons harus menggemakan identitas permintaan yang sesuai. Keduanya bilangan bulat positif `u64`. Jika penghitung habis, hentikan sesi terkait tanpa memakai ulang nomor.

Contoh satu klik dan balasan pada generasi 7, setelah Hello dan Load berhasil.

```json
{"protocol":1,"type":"Update","id":"local.counter","generation":7,"request_id":3,"event":1,"current":0}
```

```json
{"protocol":1,"type":"Value","id":"local.counter","generation":7,"request_id":3,"value":1}
```

`Error` mengandung `code` yang dikenal dan pesan pendek yang diperlakukan sebagai teks. Tipe asing, frame terpotong, respons ganda, permintaan di luar urutan atau ID yang salah pada pipe aktif membatalkan worker tersebut. Respons sah yang sudah masuk antrean UI dari generasi lama dibuang tanpa memengaruhi worker pengganti. Jangan menerima instruksi pembukaan file, URL atau perintah dari output worker.

### Batas operasional awal untuk diuji

| Sumber daya | Usulan awal | Perilaku saat mencapai batas |
|---|---|---|
| Worker | Maksimal 8 extension aktif termasuk slot yang sedang dimuat. Satu slot tambahan khusus calon pengganti saat Reload. | Tolak pemuatan tambahan dengan alasan yang terlihat. Antrekan startup secara bertahap. Hitung proses yang belum selesai dihentikan. |
| Permintaan | Satu operasi aktif per worker. Satu calon pengganti pada satu waktu untuk seluruh aplikasi. | Tampilkan **Busy**. Nonaktifkan klik berulang selama pembaruan. **Cancel** dan **Disable** tetap dapat memutus operasi. |
| Waktu | 3 detik untuk spawn hingga Ready, 500 ms untuk Update, 1 detik untuk Shutdown | Catat jenis kegagalan. Cabut rute, hentikan proses yang macet dan tunggu status akhirnya secara asinkron. Jangan mengulang klik secara otomatis. |
| Diagnostik | Maksimal 100 entri per extension, maksimal 1 KiB per entri | Buang entri terlama. Baca stderr secara terpisah agar pipe penuh tidak menghambat proses. Batasi laju dan jangan menampilkan isi mentah yang sensitif. |

Batas ini usulan untuk diukur di perangkat nyata. Gunakan [`kill_on_drop`](https://docs.rs/tokio/latest/tokio/process/struct.Command.html#method.kill_on_drop) sebagai cadangan. Supervisor tetap bertanggung jawab menunggu [status akhir proses anak](https://docs.rs/tokio/latest/tokio/process/struct.Child.html#method.wait) dan menyelesaikan pembacaan pipe. Jika proses belum berhasil ditutup, tahan slotnya, tandai **Stopping** dan laporkan masalah tanpa memblokir UI.

**Batas kepercayaan.** Proses terpisah membantu menghentikan pekerjaan yang macet. Fuel dan memori Wasm membatasi pekerjaan guest, sementara parser, kompilator dan proses tetap memakai sumber daya OS. Sampai pengendalian proses, izin OS, memori total dan penghentian turunan teruji di Windows, Linux dan macOS, batasi uji coba ke extension lokal buatan sendiri. Jika kebijakan isolasi yang dibutuhkan tidak tersedia, batalkan aktivasi. Jangan beralih otomatis ke eksekusi di proses Iced.

## 5. Tab, halaman dan widget yang dibentuk dari manifest

Saat ini [bar tab Iced](../../src/iced_ui/shell.rs), [enum tab bawaan](../../src/iced_ui/main.rs) dan indeks layout [`Tab::ALL`](../../src/iced_ui/traffic/split.rs) berukuran tetap. Jangan menambahkan nama extension ke enum dan menghitung ulang indeks itu. Simpan tiap extension di registry runtime terpisah, dengan pasangan ID tab extension yang unik. Saat terpilih, area konten utama memakai renderer generik untuk halaman aktif. Bar extension berisi judul tabnya. Subbar berisi halaman yang dideklarasikan. Menu dan palet perintah membaca registry yang sama dan mengarahkan ke ID stabil, bukan posisi array.

Runtime mempertahankan widget Kibo dengan [Iced `Element`](https://docs.rs/iced/0.14.0/iced/struct.Element.html) dan tema aktif. [Markdown Iced](https://docs.rs/iced/0.14.0/iced/widget/markdown/index.html) menerima teks di parser bawaan. [Tabel Iced](https://docs.rs/iced/0.14.0/iced/widget/table/index.html) menerima baris dengan kolom bertipe data. Untuk tata letak data konfigurabel, host mengubah node JSON yang lolos validasi menjadi widget Iced yang dibatasi daftar komponen. Tidak ada pembacaan atau eksekusi kode antarmuka dari folder extension.

### Bahasa tampilan awal

Representasi komponen yang diusulkan untuk v1 adalah pohon JSON. Setiap halaman mempunyai pohon berbeda. Layout bertingkat menentukan susunan. `split` menampilkan dua panel di layar lebar dan menyusunnya vertikal di jendela sempit. `when` mengendalikan komponen yang terlihat dari checkbox atau pilihan `select`. Host yang mengubah pohon itu menjadi widget native. Nama komponen dan nama extension tidak mempunyai cabang khusus di kode renderer.

| Jenis komponen | Bentuk data | Perilaku host |
|---|---|---|
| `text`, `divider`, `markdown` | Teks biasa, garis atau Markdown | Gunakan tipografi dan warna tema Kibo. Link external diblokir dahulu. Markdown tidak boleh memuat gambar remote atau membuka URI. |
| `column`, `row`, `split`, `panel` | Anak dalam susunan vertikal, horizontal, responsif atau card | Rekursi setelah pemeriksaan kedalaman, jumlah node dan ukuran. Layout baru otomatis dirender dalam susunan yang berbeda. |
| `button` | Label dan aksi bernama | Mapping daftar aksi tetap ke event bertipe. Host memeriksa ID target pada halaman yang sedang aktif. |
| `input`, `checkbox`, `select` | ID, label, nilai dan batas | Input dibatasi panjangnya. Nilai tiap halaman terpisah. Dropdown hanya dapat memilih opsi yang terdaftar. |
| `number`, `progress` | Nilai, rentang dan target lokal | Host mengubah nilai yang terbatas dan menggambar indikatornya. |
| `table` | Kolom, baris teks dan ID | Header bisa mengurutkan, pencarian memfilter semua kolom, halaman menampilkan lima baris sekali dan scroll horizontal aktif jika sempit. |
| `preview` | ID kolom teks di halaman yang sama | Parsing Markdown berulang memakai teks lokal yang pendek. |

### Contoh pembaruan tampilan

Contoh pilihan **Reminder / Schedule** pada [manifest Workshop](../../examples/extensions/workshop/manifest.json) menukar subtree yang tampak. Pilihan baru memperlihatkan tabel empat baris yang telah disediakan manifest. Contoh **Reading note** menggunakan komponen `preview` untuk merender Markdown dari nilai input.

```json
{
  "type": "when",
  "target": "mode",
  "equals": "Schedule",
  "children": [
    {
      "type": "table",
      "id": "schedule",
      "columns": ["Time", "Activity"],
      "rows": [
        ["09:00", "Welcome and demonstration"],
        ["09:10", "Sew the spine"],
        ["09:35", "Show finished books"],
        ["09:40", "Questions"]
      ]
    }
  ]
}
```

Manifest divalidasi dua langkah. Pertama, tiap ID kontrol harus unik dalam satu halaman. Kedua, setiap `when`, `preview`, `progress` dan aksi harus menunjuk ke kontrol atau halaman bertipe yang cocok di extension yang sama. Hanya komponen di atas yang boleh diterima. Tolak bidang ekstra, tipe tidak dikenal, level lebih dari delapan, total lebih dari 128 node, tabel lebih dari delapan kolom atau 500 baris, dan konten teks di luar batas. Batas ini keputusan awal untuk eksperimen. Uji perubahan file dan beban ukuran maksimum sebelum dijadikan spesifikasi SDK.

### Sinkronisasi UI dengan runtime

Bila extension mendapat worker, event tombol yang dikenal hanya boleh membawa ID halaman, ID komponen, generasi runtime dan data input bertipe. Gambar tetap berada di host. Worker meminta pembaruan data melalui perintah API yang eksplisit. Host menerapkan pembaruan pada model aktif, memvalidasi batas, lalu merender ulang pohon. Dengan demikian worker tidak menurunkan kode Iced atau memilih widget internal. Respons lama dari generasi sebelumnya harus ditolak.

`when`, tabel, scroll, tab dan layout boleh berinteraksi seketika di host untuk data lokal. Operasi yang perlu runtime menunjukkan **Busy**, menonaktifkan aksi berulang dan mengirim respons melalui nomor permintaan. Semua nilai hasil diperiksa lagi sebelum digambar. Satu halaman tidak boleh menulis atau mengubah state halaman extension lain melalui pemanggilan ID yang ditebak.

**Komponen v1 adalah kontrak yang dibatasi.** HTML, JavaScript, CSS sewenang-wenang, callback closure, `iced::Element` buatan guest, ekstensi tema dan akses renderer tidak termasuk kontrak itu. Form bertingkat, file picker, render gambar, model data tabel bertipe dan visualisasi memerlukan komponen serta peristiwa yang didefinisikan terpisah. Setiap penambahan harus masuk versi API yang jelas dan menerima tes ukuran layar dan state.

## 6. Siklus hidup dan pemulihan

```mermaid
stateDiagram-v2
    [*] --> Unloaded
    Unloaded --> Inspecting: Load folder
    Inspecting --> Unloaded: Batal
    Inspecting --> Active: Manifest sah · daftarkan tab
    Inspecting --> Unloaded: File salah · tampilkan kesalahan
    Active --> Updating: Perubahan manifest
    Updating --> Active: Pemeriksaan dan swap berhasil
    Updating --> Active: Pemeriksaan gagal · tampilan lama dipakai
    Active --> Stopping: Remove atau tutup aplikasi
    Stopping --> Unloaded: Registry dicabut
```

| Operasi pengguna | Tindakan Kibo yang diusulkan |
|---|---|
| **Load folder** | Pilih satu folder. Periksa, simpan referensi, dan bentuk tab serta halaman dari manifest. Jika worker nanti wajib untuk data runtime, tab hanya dibuka setelah worker Ready. |
| **Pindah tab / halaman** | Pertahankan status tiap extension dan halaman. Buang hasil async dari route lama. |
| **Perubahan manifest** | Periksa ulang folder otomatis. Buat calon config di belakang layar, bandingkan identitas, validasi seluruh pohon, migrasikan state yang cocok lalu lakukan swap atomik. |
| **Reload gagal** | Biarkan config, UI dan state terakhir tetap aktif. Tampilkan Error dengan waktu. Aksi **Retry** membaca ulang file dan membuat tiket baru. |
| **Disable** | Cabut pintu masuk aksi baru, batalkan picker/scan, hentikan worker bila sudah ada, simpan atau buang state sesuai kebijakan yang diumumkan. |
| **Remove** | Batalkan watcher dan tugas yang terkait, tunggu penutupan runtime, kemudian hapus entry registry, tab, setting dan state. Biarkan source di folder pengguna. |

Penggantian runtime memakai monotonik `generation` dan `request_id`. Setiap aksi mengingat keduanya. Bila worker lama membalas setelah Reload atau Remove, host mengabaikan responsnya. Calon runtime divalidasi penuh sebelum menonaktifkan versi yang sekarang. Jika Load pertama gagal, tidak ada baris tab kosong.

## 7. Penyimpanan dan startup

**Folder** — pilih folder extension, bukan file executable. Untuk UI yang mudah, pengguna memilih dari **Installed → Add → Select folder… → Load**. Bisa juga drag satu direktori ke dialog bila platform mengizinkan. Daftar awal kosong. Tampilkan ringkasan dan digest sebelum Load. Prompt persetujuan menampilkan nama, ID, vendor, API, akses yang diminta dan isi tab. Jika tidak ada izin, tulis **No additional access**. Tambahkan **Trust this version** dengan hash persis.

**Registry terpisah dari proyek.** Simpan di profil pengguna, misalnya `%APPDATA%/Kibo/extensions/registry.json` pada Windows dan direktori data aplikasi Kibo pada sistem lain. Simpan format registry, ID, versi, path folder, pilihan enable/startup, digest persetujuan, `api`, versi Kibo terakhir dan update timestamp. Jangan simpan isi Wasm, state extension atau kredensial mentah tanpa kebutuhan. Berkas setting tidak disimpan di folder proyek target.

Tulis melalui file sementara di direktori sama, flush, kemudian replace atomik. Saat startup, tampilkan folder yang diingat, verifikasi ulang manifest, digest, versi API, permission dan keadaan enable. Jangan memulai worker jika disabled atau digest berubah. Pengguna bisa **Review changed version**, **Reload** atau **Remove**. Mulai hanya extension yang pengguna tandai **Start when Kibo opens**, serialkan aktivasi dan terapkan batas jumlah worker.

**State runtime** — simpan dengan format berversi yang memuat status tab yang dibuka serta nilai komponen yang punya ID stabil. Batasi total byte per extension dan hapus berdasarkan ID atau perintah hapus semua data. Saat migrasi gagal, tawarkan mulai tanpa data lama. UI extension dan pengaturan tetap ada walau tab extension sedang tertutup.

**Signing opsional setelah model folder bekerja.** Identitas folder dan digest bukan bukti penerbit. Bila ada Shop atau update publik, tanda tangan serta rantai metadata otoritas harus diverifikasi, mencegah downgrade, dan mencocokkan byte yang benar-benar dijalankan. Riset [TUF tentang pembagian metadata dan kunci update](https://theupdateframework.io/docs/metadata/) relevan untuk update bertanda tangan dan pemulihan dari kompromi kunci.

## 8. Tahap implementasi dan tes penerimaan

| Urutan | Tanggung jawab file | Definition of done |
|---|---|---|
| 1 · Komponen dan schema | `src/extensions/manifest.rs`, `schema.rs`, `src/iced_ui/extensions/render.rs` | Parse tanpa panik. Validasi duplicate key, ukuran, nesting dan referensi. Renderer layar lebar/sempit dan light/dark. Snapshot native widget tree. |
| 2 · Load folder | `folder.rs`, `picker.rs`, `src/iced_ui/extensions/installed.rs` | Folder chooser, preview metadata, Load sekali mengaktifkan semua halaman. Jalur terlambat atau manifest berubah tidak mengacaukan daftar. |
| 3 · State interaksi | `registry.rs`, `events.rs`, `src/iced_ui/main.rs`, `shell.rs`, `palette.rs`, `menubar.rs`, `shortcuts.rs` | ID stable pada klik, input dan halaman. Tab, command palette dan menu konsisten. Tidak mengubah indeks dan ukuran tab traffic bawaan. |
| 4 · Worker | `worker.rs`, `protocol.rs`, entry dispatch di `main.rs`, supervisor tokio | Tes Hello/Load/Update/Shutdown, request stale, nilai salah, malformed frame, EOF, panic, timeout dan kill/wait. Jalankan Kibo dari shortcut dan instalasi GUI pada Windows, Linux dan macOS. |
| 5 · Otomasi file | `watcher.rs`, pembaruan registry | Reload perubahan manifest tanpa freeze. Calon config divalidasi sebelum swap. Uji edit saat tab atau worker sibuk, rename dan delete folder. |
| 6 · Persistensi dan rilis | `registry.rs`, `state.rs`, installer dan pipeline distribusi | Tak menulis project file. Verifikasi migrasi, izin, signature dan konsistensi update dalam empat kombinasi platform. SDK, manifest reference dan tutorial berasal dari parser/renderer yang sama. |

**Tes konkret** — implementasi menghasilkan event klik nyata pada test renderer Iced. Load dua manifest dengan nama tab, kontrol dan nilai berulang. Pastikan route tidak saling bocor. Ubah form menjadi split dan table. Ubah viewport ke 850 dan 430 piksel. Ketik Markdown saat tab pindah. Muat tabel kosong, maksimal dan hasil filter nol. Kirim click berulang selama busy. Hapus extension saat pemilih atau reload berlangsung. Muat manifest dengan duplicate key, ID/action/target keliru, control Unicode, nesting dan jumlah row berlebih. Verifikasi langkah error mempertahankan UI aktif. Uji tema, navigasi keyboard, fokus, scrollbar dan aksesibilitas native. Jangan klaim sandbox sebelum pembatas proses lintas platform diuji.

**Status uji eksperimen.** `examples/extension_renderer` adalah aplikasi contoh standalone yang memakai dependency Iced workspace, bukan UI utama Kibo. Build debug berhasil pada Windows. Lima belas tes Iced headless mencakup klik riil, pemilihan folder simulasi, route antarextension, pencarian/urut/halaman tabel, state input, preview Markdown, dropdown kondisional, `when` di dalam `row`/`split`, aksi terhadap kontrol tersembunyi, layout responsif, perubahan manifest hot-reload, penolakan file salah, duplicate key bersarang, karakter kontrol Unicode, tabel kosong dan maksimal, batas delapan folder, serta UI dua tema. Rincian ada di [views.md](views.md). Integrasi renderer ini ke UI utama Kibo belum dikerjakan. Runtime inti di `src/extensions/` (manifest, folder, worker, supervisor, registry) diuji terpisah di `tests/extensions_worker.rs`, tetapi belum terhubung ke renderer, tab, atau persistensi UI Kibo.

## 9. Dasar keputusan dan bacaan

### Paper

| Studi | Dampak pada keputusan rancangan |
|---|---|
| Robert Haas et al., [Bringing the Web up to Speed with WebAssembly](https://pldi17.sigplan.org/details/pldi-2017-papers/48/Bringing-the-Web-up-to-Speed-with-WebAssembly) (PLDI 2017). | Wasm memberi format validasi dan eksekusi portable. Ini bukan lifecycle UI, pilihan permission atau batas sumber daya host. |
| Andrea Carlini, Adrienne Porter Felt, Dan Wagner, [An Evaluation of the Google Chrome Extension Security Architecture](https://www.usenix.org/conference/usenixsecurity12/technical-sessions/presentation/carlini) (USENIX Security 2012). | Model deklaratif untuk contributor UI dan eksplisititas akses membantu menyusun API yang mudah diperiksa. Permissions perlu dibuat sempit. |
| Robert N. M. Watson et al., [Capsicum: Practical Capabilities for UNIX](https://www.usenix.org/conference/usenixsecurity10/capsicum-practical-capabilities-unix) (USENIX Security 2010). | Akses ke sistem perlu diberikan melalui kemampuan spesifik. Komunikasi API harus dikendalikan host. Proses worker sendiri tidak membuat izin OS minimum. |
| Deian Stefan et al., [Retrofitting Fine-Grained Isolation in the Firefox Renderer](https://www.usenix.org/conference/usenixsecurity20/presentation/narayan) (USENIX Security 2020). | Batas guest–host perlu tipe dan validasi eksplisit di setiap lintasan data. Diterapkan pada ID event, hasil angka dan layout. |
| Manuel Shillaker, Peter Pietzuch, [Faasm: Lightweight Isolation for Efficient Stateful Serverless Computing](https://www.usenix.org/conference/atc20/presentation/shillaker) (USENIX ATC 2020). | Pisahkan keputusan memori/eksekusi Wasm dari resource control host dan pembaruan state. |
| Virginia I. U. Wolfinger et al., [A Component Plug-in Architecture for the .NET Platform](https://ase.jku.at/publications/2006/JMLC2006_Plugins.pdf) (JMLC 2006). | Kontribusi masuk ke host melalui extension points dan lifecycle. Ini memandu registry tab dan proses reload. |
| Justin Samuel et al., [Survivable Key Compromise in Software Update Systems](https://theupdateframework.github.io/papers/survivable-key-compromise-ccs2010.pdf) (CCS 2010). | Tanda tangan saja perlu metadata role, version/freshness dan perlindungan dari rollback. |

### Contoh produk

[Open Suite Kibo sudah menyerupai tahapan UI hingga Java runtime](#1-acuan-open-suite). [VS Code extension host](https://code.visualstudio.com/api/advanced-topics/extension-host) memberi perbandingan lokasi proses. [VS Code tree view API](https://code.visualstudio.com/api/extension-guides/tree-view) menunjukkan pemisahan state provider dan tampilan host. [Zed developing extensions](https://zed.dev/docs/extensions/developing-extensions) meminta pengguna memilih folder source untuk membangun extension selama pengembangan. Kibo dapat menawarkan pengalaman instalasi folder siap pakai tanpa proses build di sisi pengguna.

### Referensi Rust dan Iced

- [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/) mencakup naming, interoperability, type safety, error handling, extensibility dan dependability. Tambah test pada setiap jenis widget manifest.
- [Rust 2024 unsafe attributes](https://doc.rust-lang.org/edition-guide/rust-2024/unsafe-attributes.html), [C ABI dan `no_mangle`](https://rust-lang.github.io/rfcs/1510-cdylib.html) berlaku untuk guest export; jangan memakai ABI Rust internal sebagai format plugin.
- [Cargo build scripts](https://doc.rust-lang.org/cargo/reference/build-scripts.html), [procedural macros](https://doc.rust-lang.org/reference/procedural-macros.html), [Cargo `--locked`](https://doc.rust-lang.org/cargo/commands/cargo-build.html), dan [Wasm target `wasm32-unknown-unknown`](https://doc.rust-lang.org/rustc/platform-support/wasm32-unknown-unknown.html) menjadi panduan build.
- [Iced 0.14 Element](https://docs.rs/iced/0.14.0/iced/struct.Element.html), [widget Markdown](https://docs.rs/iced/0.14.0/iced/widget/markdown/index.html), dan [widget Table](https://docs.rs/iced/0.14.0/iced/widget/table/index.html) adalah widget host yang sudah dipakai dalam eksperimen.
- [Wasmi config](https://docs.rs/wasmi/latest/wasmi/struct.Config.html), [Wasmi StoreLimitsBuilder](https://docs.rs/wasmi/latest/wasmi/struct.StoreLimitsBuilder.html), [Tokio child lifecycle](https://docs.rs/tokio/latest/tokio/process/struct.Child.html) dan [WIT reference](https://component-model.bytecodealliance.org/design/wit.html) menjadi rujukan API.
