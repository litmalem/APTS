# Evaluasi Simulasi RL online

Seluruh interaksi dan observasi berasal dari simulator lokal. Bobot risiko dan relasi konfigurasi adalah sintetis.
Fixture menggunakan ID CAPEC dalam proyeksi berbentuk BRON; bukan snapshot katalog BRON otoritatif.

Anggaran setiap varian: 512 transisi per training seed. Training seed: [7, 19, 31].
Evaluasi membekukan seluruh kebijakan pada 64 seed terpisah: 10000–10063.

| Varian | Mean return | SD antar training seed | Mean SD lintas evaluation seed | Mean biaya observasi |
|---|---:|---:|---:|---:|
| frozen | 3.8594 | 0.0000 | 0.1049 | 0.0445 |
| online_graph | 3.8990 | 0.0148 | 0.0744 | 0.0148 |
| online_neutral | 3.8990 | 0.0102 | 0.0790 | 0.0180 |

## Respons observasi

Uji observasi A/B dengan bobot dan mask sama: total variation awal 0.176207; distribusi identik = False.
Dengan prior netral dan bobot awal nol, distribusi identik = True (hasil negatif yang diharapkan).
Perubahan distribusi ini mencakup prior dari konfigurasi yang terlihat. Ini berbeda dari pembelajaran parameter.

## Pembelajaran parameter

- Seed 7 / online_graph: 16 update; 16 mengubah parameter; rollout berikutnya memakai hasil update = True; TV observasi A/B sesudah pelatihan = 0.211677.
- Seed 7 / online_neutral: 16 update; 16 mengubah parameter; rollout berikutnya memakai hasil update = True; TV observasi A/B sesudah pelatihan = 0.038989.
- Seed 19 / online_graph: 16 update; 16 mengubah parameter; rollout berikutnya memakai hasil update = True; TV observasi A/B sesudah pelatihan = 0.177577.
- Seed 19 / online_neutral: 16 update; 16 mengubah parameter; rollout berikutnya memakai hasil update = True; TV observasi A/B sesudah pelatihan = 0.030389.
- Seed 31 / online_graph: 16 update; 16 mengubah parameter; rollout berikutnya memakai hasil update = True; TV observasi A/B sesudah pelatihan = 0.223145.
- Seed 31 / online_neutral: 16 update; 16 mengubah parameter; rollout berikutnya memakai hasil update = True; TV observasi A/B sesudah pelatihan = 0.082388.

JSON pendamping menyimpan konfigurasi, versi fixture/skenario, checkpoint, seed, distribusi aksi, dan hash parameter sebelum/sesudah setiap update.

## Hasil evaluasi

Selisih return online graf terhadap beku: +0.0396; meningkat pada eksperimen ini = True.
Selisih prior graf terhadap netral: +0.0000; membantu pada eksperimen ini = False.
Kandidat, reward, anggaran interaksi, dan parameter awal sama pada ablation prior. Angka positif/negatif dilaporkan tanpa klaim signifikansi statistik.

## Reward dan batas hasil

Dua jalur CAPEC-66 dan CAPEC-152 menuju CFG-A yang sama: risiko 0 → 4 → 4; reward 3.95 lalu -0.05 (biaya langkah 0.05). Konfigurasi dihitung sekali.
Biaya fixture 0.15 ditambahkan ke biaya langkah 0.05. Akhir alami dipisahkan dari batas waktu; batas waktu/batch memakai bootstrap critic.
Hasil ini hanya berlaku untuk permainan simbolik dan tidak membuktikan eksploitasi atau kerentanan target nyata.
