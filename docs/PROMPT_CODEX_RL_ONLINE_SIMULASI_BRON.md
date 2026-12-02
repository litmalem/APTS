# Prompt Codex — Eksperimen RL online dengan BRON di APTS

## Tujuan dan batas eksperimen

Bangun eksperimen riset terpisah yang dapat diakses dari workspace Exploitation. Lingkungan eksperimen adalah permainan simbolik dalam memori. Tujuan ilmiahnya adalah mengukur apakah agen dapat mengubah keputusan berdasarkan observasi baru serta belajar selama interaksi. Hasilnya berlaku untuk simulasi, bukan bukti eksploitasi atau kerentanan suatu aset. Prompt ini tidak mencakup eksekusi terhadap target jaringan, pengiriman payload, atau integrasi dengan gateway fuzzing aktif.

## Analisis implementasi awal

Pada kode yang telah ditinjau, Stage 5.6 menggunakan bobot Masked PPO v2 opsional untuk memberi skor per jalur. Trainer di `masked_ppo.py` membentuk episode dari efek aksi simbolik. Pelatihan tersebut dan pemuatan checkpoint di `exploitation.py` merupakan dua proses terpisah. Memuat ulang bobot atau mengurutkan ulang kandidat pada setiap langkah belum menunjukkan pembelajaran online. Panel fuzzing pada UI menghasilkan rencana dry-run.

## Tugas implementasi

1. Tambahkan lingkungan eksperimen lokal yang menerima ID skenario dan seed. Gunakan snapshot BRON kecil, berversi, dan hanya-baca. Input terbatas pada ID node, edge, bobot risiko sintetis, dan konfigurasi fiktif. Pisahkan state internal simulator dari observasi yang diterima agen. Lingkungan tidak menerima URL, kredensial, request descriptor, atau akses transport.
2. Beri BRON tiga peran yang dapat diuji secara terpisah.
   - **Ruang aksi.** Node CAPEC yang berelasi dengan konfigurasi fiktif membentuk pilihan langkah simbolik red agent. Satu aksi memilih sebuah ID dalam permainan. Mask menghapus pilihan yang tidak tersedia pada state saat ini. Bila semua pilihan tertutup, akhiri episode dengan alasan eksplisit.
   - **Pengetahuan perilaku.** Berikan prior awal berdasarkan relasi CAPEC dengan konfigurasi yang sedang terlihat. Catat sumber edge dan versi snapshot. Agen tetap dapat memilih kandidat lain yang valid. Gunakan prior netral bila relasinya tidak diketahui. Jangan menafsirkan edge sebagai probabilitas keberhasilan.
   - **Reward.** Definisikan fungsi risiko permainan sebagai jumlah bobot konfigurasi fiktif berbeda yang berstatus terdampak dalam state simulator. Reward satu langkah adalah perubahan risiko sesudah dan sebelum langkah, dikurangi biaya langkah. Hitung kontribusi satu konfigurasi sekali meskipun beberapa jalur mengarah padanya. Tandai bobot yang diberikan oleh penyusun skenario sebagai sintetis. Graf menyumbang relasi dan dasar perhitungan, sedangkan simulator menentukan perubahan status.
3. Implementasikan siklus online. Pada setiap langkah, bentuk observasi, terapkan mask, pilih aksi dengan kebijakan saat ini, lalu panggil fungsi transisi simulator. Simpan observasi baru, reward, dan indikator akhir episode. Untuk PPO, kumpulkan rollout dengan versi kebijakan yang sama lalu lakukan pembaruan setelah satu batch. Gunakan kebijakan hasil pembaruan untuk rollout berikutnya dalam sesi yang sama. Catat perubahan parameter aktual dan bedakan episode yang berhenti secara alami dari episode yang mencapai batas langkah.
4. Sediakan pengganti fuzzing berupa **fixture observasi**. Fixture mengembalikan salah satu simbol yang sudah ditentukan skenario, misalnya observasi A, observasi B, atau data tidak tersedia. Setiap pengambilan memiliki biaya. Ini memungkinkan pengujian nilai informasi tambahan tanpa membuat request atau payload. Log harus menyatakan bahwa seluruh observasi berasal dari simulator.
5. Tampilkan sesi pada panel berlabel **Simulasi RL online**. Tampilkan satu baris per langkah berisi ID episode, langkah, aksi simbolik, observasi, komponen reward, serta versi kebijakan saat aksi dipilih. Simpan catatan eksperimen secara terpisah dari evidence misi. Sesi harus dimulai secara eksplisit dan dapat dihentikan.

## Evaluasi dan kriteria penerimaan

| Pertanyaan | Pemeriksaan |
|---|---|
| Apakah agen adaptif? | Pada dua skenario dengan state awal yang tampak sama, berikan observasi berbeda sesudah langkah pertama. Bandingkan distribusi aksi berikutnya dengan versi kebijakan dan mask yang sama. Laporkan bila keduanya identik. |
| Apakah pembelajaran berlangsung online? | Tunjukkan bahwa transisi yang baru dikumpulkan menghasilkan pembaruan bobot dan bahwa rollout berikutnya memakai bobot tersebut. Simpan jumlah transisi, nomor pembaruan, serta hash parameter sebelum dan sesudah. |
| Apakah pembaruan meningkatkan hasil? | Bandingkan kebijakan beku dan kebijakan online dari bobot awal yang sama, dengan anggaran interaksi setara. Evaluasi pada seed terpisah sambil membekukan kedua kebijakan. Laporkan return, biaya observasi, dan variasi lintas seed. Perubahan bobot saja belum menunjukkan peningkatan. |
| Apakah prior perilaku BRON bermanfaat? | Bandingkan prior graf dengan prior netral sambil mempertahankan kandidat, reward, dan anggaran yang identik. |
| Apakah reward sesuai definisi? | Uji graf dengan dua jalur menuju konfigurasi yang sama. Verifikasi perhitungan secara manual. Memilih ulang konfigurasi yang statusnya tetap tidak menghasilkan tambahan reward risiko. |
| Apakah hasil dapat direproduksi? | Rekam versi skenario, snapshot graf, seed, dan konfigurasi pembelajaran. Pastikan percobaan dapat berjalan sepenuhnya tanpa koneksi jaringan. |

## Hasil yang diminta dari Codex

Serahkan implementasi simulator, fixture sintetis, panel observasi, dan laporan evaluasi singkat. Dalam laporan, bedakan keputusan yang berubah akibat observasi, perubahan parameter akibat pembelajaran, dan perubahan hasil evaluasi. Laporkan hasil negatif maupun positif. Jangan menggeneralisasi hasil simulator menjadi klaim tentang keberhasilan pada target nyata.
