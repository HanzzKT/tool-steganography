# Stego CTF (`stego_ctf`)

Tool **Steganography & Digital Forensics CTF** berbasis Rust dengan mode interaktif (`stego_ctf> `) dan dukungan semua ekstensi file.

## Fitur Utama

- **Mode Interaktif (`stego_ctf>`)**: Jalankan sekali tanpa argumen untuk masuk ke prompt interaktif beserta panduan berbahasa Indonesia.
- **Inspeksi Forensics (`inspect`)**:
  - Deteksi *Magic Bytes* (PNG, JPEG, BMP, GIF, WEBP, WAV, TIFF, PDF, MP3, MP4, ZIP/DOCX/APK, RAR, 7Z, ELF, PE/EXE).
  - Membaca metadata chunk `tEXt` pada PNG.
  - Membaca segmen JPEG `COM` (`FF FE`) dan `APP1` (`FF E1`), otomatis decode hex jika valid, serta simpan via `--dump-com`.
  - Mendeteksi container `STEGCTF1` dan *trailing bytes* setelah EOF (PNG, JPEG, PDF) serta simpan via `--dump-eof`.
- **Sembunyikan Data (`hide`)**:
  - Menyisipkan pesan teks (`-m`) atau file ekstensi apa saja (`-f`).
  - Mendukung mode **LSB** (otomatis untuk `.png`, `.bmp`, `.tif`, `.tiff`, `.tga`, `.qoi`) dan mode **EOF** (otomatis untuk **semua ekstensi file lain** seperti `.jpg`, `.pdf`, `.mp3`, `.mp4`, `.zip`, dll.).
  - Opsional enkripsi XOR dengan `-k <SANDI>`.
- **Ekstrak Data (`extract`)**:
  - Otomatis mendeteksi mode `EOF` maupun `LSB`.
  - Mode `--raw` untuk membaca bit LSB mentah pada soal CTF eksternal.

## Cara Build & Menjalankan

```bash
cargo build --release
```

Jalankan dalam mode interaktif:

```bash
cargo run --release
```

Atau jalankan perintah langsung di dalam prompt `stego_ctf>`:

```text
stego_ctf> panduan
stego_ctf> inspect -i foto.jpg
stego_ctf> inspect -i soal.jpg --dump-com kunci.pem
stego_ctf> inspect -i soal.jpg --dump-eof sisa.bin
stego_ctf> extract -i soal.png --raw --bytes 256
stego_ctf> hide -i foto.jpg -o hasil.jpg -f rahasia.zip -k sandi123
stego_ctf> extract -i hasil.jpg -k sandi123
```

## Latihan Lokal

Folder `latihan_ctf/` berisi 4 file soal latihan untuk menguji teknik PNG `tEXt`, raw LSB, JPEG EOF ZIP, dan JPEG `COM` hex.

## Pengujian

```bash
cargo test
```
