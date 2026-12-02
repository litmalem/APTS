# Simulasi RL online

Buka `/pentest/exploitation/`, lalu panel **Simulasi RL online**. Pilih skenario, seed, anggaran, ukuran batch, prior graf/netral, dan pembaruan online/beku. Klik **Mulai sesi**. **Hentikan** menyelesaikan chunk yang sedang berjalan (maksimal 16 transisi dari UI), lalu membuang rollout parsial yang belum dipelajari dan mencatat jumlahnya. Tidak ada worker yang berjalan di latar belakang setelah chunk selesai. Memuat ulang halaman hanya memulihkan tampilan; **Lanjutkan** diperlukan untuk mengambil transisi berikutnya.

Konfigurasi, seed, dan versi fixture yang sama mengidentifikasi sesi yang sama secara idempoten. Ubah seed untuk sesi baru. Konkurensi memakai revisi yang diharapkan; dua tab tidak dapat menggandakan chunk dengan revisi yang sama. Setelah konflik, muat ulang halaman untuk mendapatkan revisi terakhir.

## Batas data

Simulator hanya menerima ID skenario yang sudah dibundel dan konfigurasi belajar terbatas. Tidak ada input URL, kredensial, payload, descriptor request, objek transport, atau graf misi. Semua pengamatan diberi sumber `SIMULATOR`. Modul tidak memanggil gateway, fuzzing, CTI, scope/RoE, atau evidence misi.

Fixture `pentest_subsystem/fixtures/rl_bron_v1.json` adalah proyeksi BRON sintetis dengan ID CAPEC, dua konfigurasi fiktif, bobot risiko sintetis, dan edge dengan sumber penyusun skenario. Ini bukan salinan katalog BRON otoritatif. Versi dan hash fixture dipin di kontrak; perubahan memerlukan pembaruan versi/hash eksplisit. Fixture tidak ditulis oleh simulator. Edge hanya asosiasi, bukan probabilitas keberhasilan. Aturan transisi simulator yang menetapkan konfigurasi terdampak.

Tiga peran graf dipisahkan: ID CAPEC membentuk kandidat aksi; relasi ke konfigurasi terlihat memberikan offset logit prior 0.4 (relasi tidak diketahui/netral = 0); konfigurasi unik dan bobot sintetisnya mendefinisikan risiko. Prior tidak menutup aksi valid lainnya. Mask menutup aksi yang sudah dipakai; keadaan tanpa aksi berakhir dengan alasan `NO_VALID_ACTIONS`.

State internal menyimpan cabang tersembunyi dan konfigurasi terdampak. Kebijakan hanya melihat simbol pengamatan, konfigurasi terlihat, ketersediaan fixture, dan nomor langkah. `FIXTURE-OBSERVE` berbiaya 0.15, selain biaya langkah 0.05. Simbolnya A, B, atau NO_DATA; tidak ada request/payload yang dibangun.

## Pembelajaran dan rekaman

Kebijakan baru menggunakan actor linear softmax dengan mask dan critic linear. Fitur actor/critic: bias, one-hot UNKNOWN/A/B/NO_DATA, dan ketersediaan fixture. Parameter awal nol; prior graf adalah offset terpisah. Sampling hanya dalam simulator menggunakan seed server yang tercatat per transisi, sehingga pengulangan input menghasilkan aksi yang sama. Kebijakan exploitation produksi tetap memakai jalur yang sudah ada.

PPO mengumpulkan batch dengan satu versi kebijakan, lalu mengoptimalkan surrogate terklip menggunakan probabilitas aksi saat pengumpulan. Critic memberi baseline. Return memakai bootstrap untuk batas waktu atau potongan batch, dan nol sesudah akhir alami. Update dipakai pada transisi berikutnya dalam sesi yang sama. Batch terakhir boleh lebih kecil daripada ukuran konfigurasi. Mode beku memakai anggaran yang sama tanpa update.

Reward = risiko sesudah − risiko sebelum − biaya langkah − biaya fixture. Risiko adalah jumlah bobot konfigurasi berbeda yang terdampak. Dua jalur ke konfigurasi yang sudah terdampak tidak menambahkan risiko lagi.

Rekaman disegel dengan kontrak SHA-256 kanonis repositori. Setiap langkah menyimpan observasi sebelum/sesudah, mask, prior dan sumber edge, versi snapshot, aksi, komponen reward, flag terminated/truncated, seed sampling, versi kebijakan, dan hash parameter. Update mencatat jumlah transisi, nomor update, hash sebelum/sesudah, perubahan actor, serta norma perubahan parameter. `GOAL_REACHED`/`NO_VALID_ACTIONS` dipisahkan dari `TIME_LIMIT`; penghentian pengguna/anggaran sesi dicatat terpisah dari akhir episode. Episode aktif parsial tetap terlihat pada summary.

Database eksperimen memakai nama `<nama-db-pentest>_rl_experiments.db` di direktori database Pentest. Tidak memakai koneksi/tabel misi. State untuk pemulihan disimpan privat; API hanya mengembalikan proyeksi sesi. Record sesi terakhir berisi rantai langkah/update lengkap; tabel revisi berisi indeks hash ringkas agar ukuran penyimpanan tidak tumbuh kuadratik. Tombol unduh mengekspor proyeksi publik ter-seal.

## API

| Metode | Path setelah `/api/pentest/ui/rl-simulation` | Isi |
|---|---|---|
| GET | `/scenarios` | ID skenario dan default; tidak memulai sesi |
| GET | `/session?session_id=…` | Sesi tersimpan tanpa menjalankan langkah |
| POST | `/start` | Konfigurasi simulasi terbatas; idempoten |
| POST | `/advance` | session_id, expected_revision, count (1–32) |
| POST | `/stop` | session_id, expected_revision |

Skenario: adaptive (cabang dipilih dari seed), paired-a/b (awal sama, fixture berbeda), missing-data, duplicate-path, dan blocked. Pembaruan ditolak untuk Origin lintas situs seperti route UI yang sudah ada.

## Reproduksi dan evaluasi

Dari direktori `mission_orchestrator`, tanpa dependensi ML tambahan atau koneksi jaringan:

```powershell
python -B -m run.eval_rl_simulation --output docs/rl_simulation_evaluation.json --report docs/RL_SIMULATION_EVALUATION.md
python -B -m pytest tests/test_rl_simulation.py tests/test_stage_e1_masked_ppo_v2.py tests/test_stage_f1_3_fuzz_dry_run_ui.py -q -p no:cacheprovider
node --test tests/test_rl_simulation_ui.cjs
```

Evaluasi menyamakan parameter awal dan jumlah transisi untuk kebijakan beku, online graf, dan online netral. Setelah pelatihan, seluruh kebijakan dibekukan dan dievaluasi pada seed terpisah dari seluruh seed episode pelatihan. JSON menyimpan setiap seed/return/biaya serta checkpoint akhir. Laporan membedakan respons observasi dengan bobot tetap, perubahan parameter, dan perubahan return evaluasi. Mean, variasi, hasil negatif, dan batas eksperimen dilaporkan tanpa klaim keberhasilan pada target nyata.

Game kecil ini sering mencapai risiko yang sama; perbaikan return dapat berasal dari pengurangan langkah/biaya fixture. Tidak ada klaim bahwa mencari observasi selalu bermanfaat atau bahwa prior graf selalu membantu.

## Validasi implementasi

Pada 2 Desember 2026, rangkaian simulator baru, PPO v2, dry-run UI, dan Stage 5.6 lulus: 77 test Python pada gabungan rangkaian regresi, ditambah 4 test lifecycle UI Node. Pengujian mencakup replay lintas ukuran chunk/pemulihan proses, koneksi/DNS yang diblokir, pemakaian bobot hasil update, reward konfigurasi unik, pemisahan state, serta penghentian ketika chunk sedang berjalan.

Rangkaian `tests/test_bron_graph_planning.py` memiliki 18 kegagalan verifikasi integritas output planning dan 3 test lulus. Eksekusi terpisah atas source `HEAD` (`4b312ed`) di direktori sementara tanpa perubahan simulasi menghasilkan 18 kegagalan yang sama. Ini masalah baseline yang terpisah; implementasi eksperimen tidak mengubah kontrak atau kode planning tersebut.
