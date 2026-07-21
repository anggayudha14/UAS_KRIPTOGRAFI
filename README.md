# CryptoLab — Web Simulasi Algoritma Kriptografi

Aplikasi web (Flask) untuk mensimulasikan proses enkripsi & dekripsi empat algoritma
kriptografi simetris: **DES**, **S-DES**, **AES-128**, dan **S-AES**, lengkap dengan
tampilan langkah-demi-langkah (key generation, permutasi, substitusi, XOR, round
function, dst.) untuk keperluan UAS Mata Kuliah Kriptografi.

## Teknologi yang Digunakan

- **Backend**: Python 3, Flask
- **Frontend**: HTML, CSS (custom, tanpa framework), Vanilla JavaScript (fetch API)
- Logika algoritma kriptografi diimplementasikan murni di Python (`crypto/`), tanpa
  library kriptografi eksternal, agar seluruh tahapan perhitungan dapat dicatat dan
  ditampilkan.

## Struktur Folder

```
uas_kripto/
├── app.py                  # Entry point Flask, routing halaman & API
├── crypto/
│   ├── des.py               # Implementasi DES (64-bit)
│   ├── sdes.py               # Implementasi S-DES (8-bit)
│   ├── aes.py                # Implementasi AES-128
│   └── saes.py                # Implementasi S-AES (16-bit)
├── templates/
│   ├── base.html             # Layout dasar (header, nav, footer)
│   ├── index.html             # Landing page
│   └── module.html            # Template generik untuk 4 modul simulasi
├── static/
│   ├── css/style.css          # Seluruh styling
│   └── js/
│       ├── landing.js          # Animasi hero landing page
│       └── module.js           # Logika form, panggilan API, render step
├── requirements.txt
└── README.md
```

## Cara Menjalankan Secara Lokal

1. Pastikan Python 3.9+ terpasang.
2. (Opsional) buat virtual environment:
   ```bash
   python3 -m venv venv
   source venv/bin/activate   # Windows: venv\Scripts\activate
   ```
3. Install dependency:
   ```bash
   pip install -r requirements.txt
   ```
4. Jalankan aplikasi:
   ```bash
   python app.py
   ```
5. Buka browser ke `http://127.0.0.1:5000`.

## Format Input Tiap Modul

| Modul | Plaintext/Ciphertext | Key |
|---|---|---|
| DES | 64-bit (biner 64 digit atau hex 16 digit) | 64-bit (biner atau hex 16 digit) |
| S-DES | 8-bit biner | 10-bit biner |
| AES-128 | 128-bit hex (32 digit) | 128-bit hex (32 digit) |
| S-AES | 16-bit (biner 16 digit atau hex 4 digit) | 16-bit (biner atau hex 4 digit) |

Contoh cepat untuk mencoba:

- **DES**: plaintext `0123456789ABCDEF`, key `133457799BBCDFF1` (hex) → ciphertext `85E813540F0AB405`
- **S-DES**: plaintext `10111101`, key `1010000010` (biner)
- **AES-128**: plaintext `3243f6a8885a308d313198a2e0370734`, key `2b7e151628aed2a6abf7158809cf4f3c` (test vector FIPS-197)
- **S-AES**: plaintext `6F6B`, key `A73B` (hex)

## Catatan Deployment

Untuk memenuhi ketentuan tugas, aplikasi ini perlu di-deploy ke hosting dengan domain
berakhiran `.my.id` (misalnya via layanan yang mendukung aplikasi Python/Flask seperti
Railway, Render, PythonAnywhere, atau VPS, kemudian dihubungkan ke domain `.my.id`).
Untuk production, jalankan dengan WSGI server seperti `gunicorn`:

```bash
gunicorn app:app
```

## Lisensi

Dibuat untuk keperluan tugas UAS Mata Kuliah Kriptografi.
