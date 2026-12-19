use crate::ui;
use image::RgbImage;
use std::fs;
use std::path::{Path, PathBuf};

const MAGIC_LSB: &[u8; 4] = b"STEG";
const MAGIC_EOF: &[u8; 8] = b"STEGCTF1";
const LSB_HEADER_LEN: usize = MAGIC_LSB.len() + 1 + 2 + 8;
const EOF_HEADER_LEN: usize = MAGIC_EOF.len() + 1 + 2 + 8;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Auto,
    Lsb,
    Eof,
}

pub enum SecretInput {
    Text(String),
    File { name: String, data: Vec<u8> },
}

pub enum ExtractedSecret {
    Text(String),
    File { name: String, data: Vec<u8> },
}

/// Mengubah teks/data dengan kunci XOR sederhana (berulang sepanjang data).
pub fn xor_bytes(data: &[u8], key: &str) -> Vec<u8> {
    if key.is_empty() {
        return data.to_vec();
    }
    let key_bytes = key.as_bytes();
    data.iter()
        .enumerate()
        .map(|(i, &b)| b ^ key_bytes[i % key_bytes.len()])
        .collect()
}

/// Mengecek apakah ekstensi file mendukung penyisipan LSB lossless.
pub fn is_lossless_lsb_ext(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref(),
        Some("png" | "bmp" | "tif" | "tiff" | "tga" | "qoi")
    )
}

/// Membungkus pesan atau file menjadi container biner terstruktur:
/// [magic] [kind: 1B] [filename_len: 2B BE] [payload_len: 8B BE] [filename] [payload]
fn pack_container(magic: &[u8], secret: &SecretInput, key: Option<&str>) -> Result<Vec<u8>, String> {
    let (kind, name_bytes, raw_payload) = match secret {
        SecretInput::Text(txt) => (0u8, Vec::new(), txt.as_bytes().to_vec()),
        SecretInput::File { name, data } => (1u8, name.as_bytes().to_vec(), data.clone()),
    };

    let filename_len = u16::try_from(name_bytes.len())
        .map_err(|_| "Nama file rahasia terlalu panjang".to_string())?;

    let payload = match key {
        Some(k) if !k.is_empty() => xor_bytes(&raw_payload, k),
        _ => raw_payload,
    };

    let payload_len = payload.len() as u64;

    let mut buf = Vec::with_capacity(magic.len() + 11 + name_bytes.len() + payload.len());
    buf.extend_from_slice(magic);
    buf.push(kind);
    buf.extend_from_slice(&filename_len.to_be_bytes());
    buf.extend_from_slice(&payload_len.to_be_bytes());
    buf.extend_from_slice(&name_bytes);
    buf.extend_from_slice(&payload);
    Ok(buf)
}

fn parse_header(header: &[u8], magic: &[u8]) -> Result<(u8, usize, usize), String> {
    if header.len() < magic.len() + 11 || !header.starts_with(magic) {
        return Err("Header container stego tidak ditemukan".to_string());
    }
    let off = magic.len();
    let kind = header[off];
    let name_len = u16::from_be_bytes([header[off + 1], header[off + 2]]) as usize;
    let payload_len_u64 = u64::from_be_bytes([
        header[off + 3],
        header[off + 4],
        header[off + 5],
        header[off + 6],
        header[off + 7],
        header[off + 8],
        header[off + 9],
        header[off + 10],
    ]);
    let payload_len = usize::try_from(payload_len_u64)
        .map_err(|_| "Ukuran payload melebihi batas memori".to_string())?;
    Ok((kind, name_len, payload_len))
}

fn decode_body(
    kind: u8,
    name_bytes: &[u8],
    payload_bytes: &[u8],
    key: Option<&str>,
) -> Result<ExtractedSecret, String> {
    let decoded = match key {
        Some(k) if !k.is_empty() => xor_bytes(payload_bytes, k),
        _ => payload_bytes.to_vec(),
    };

    match kind {
        0 => {
            let text = String::from_utf8(decoded).map_err(|_| {
                "Hasil ekstrak bukan teks UTF-8 valid (cek kembali `--key` jika terenkripsi)".to_string()
            })?;
            Ok(ExtractedSecret::Text(text))
        }
        1 => {
            let raw_name = String::from_utf8_lossy(name_bytes);
            // Ambil nama file saja (cegah path traversal saat ekstrak)
            let safe_name = Path::new(raw_name.as_ref())
                .file_name()
                .and_then(|n| n.to_str())
                .filter(|n| !n.is_empty())
                .unwrap_or("extracted_file.bin")
                .to_string();
            Ok(ExtractedSecret::File {
                name: safe_name,
                data: decoded,
            })
        }
        _ => Err(format!("Tipe payload tidak dikenal ({kind})")),
    }
}

/// Memuat `SecretInput` dari teks atau path file apa saja.
pub fn load_secret_input(message: Option<String>, file: Option<PathBuf>) -> Result<SecretInput, String> {
    match (message, file) {
        (Some(msg), None) => Ok(SecretInput::Text(msg)),
        (None, Some(path)) => {
            let data = fs::read(&path)
                .map_err(|e| format!("Gagal membaca file rahasia '{}': {e}", path.display()))?;
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| "Nama file rahasia tidak valid".to_string())?
                .to_string();
            Ok(SecretInput::File { name, data })
        }
        _ => Err("Pilih tepat satu: `--message <TEKS>` atau `--file <PATH>`.".to_string()),
    }
}

/// Menyisipkan teks atau file ke gambar/file pembawa (mendukung semua ekstensi).
pub fn hide(
    input_path: &Path,
    output_path: &Path,
    secret: &SecretInput,
    key: Option<&str>,
    method: Method,
) -> Result<(&'static str, usize), String> {
    let chosen = match method {
        Method::Auto => {
            if is_lossless_lsb_ext(output_path) && image::open(input_path).is_ok() {
                Method::Lsb
            } else {
                Method::Eof
            }
        }
        other => other,
    };

    match chosen {
        Method::Lsb => {
            if !is_lossless_lsb_ext(output_path) {
                return Err(
                    "Mode LSB hanya aman untuk output lossless (.png, .bmp, .tiff, .tga, .qoi). Gunakan `--method eof` untuk ekstensi lain."
                        .to_string(),
                );
            }
            let len = hide_lsb(input_path, output_path, secret, key)?;
            Ok(("LSB", len))
        }
        Method::Eof => {
            let len = hide_eof(input_path, output_path, secret, key)?;
            Ok(("EOF", len))
        }
        Method::Auto => unreachable!(),
    }
}

/// Menyisipkan container `STEG` ke LSB channel RGB gambar lossless.
fn hide_lsb(
    input_path: &Path,
    output_path: &Path,
    secret: &SecretInput,
    key: Option<&str>,
) -> Result<usize, String> {
    let img = image::open(input_path).map_err(|e| format!("Gagal membuka gambar: {e}"))?;
    let mut rgb: RgbImage = img.to_rgb8();

    let full_data = pack_container(MAGIC_LSB, secret, key)?;
    let pixels = rgb.as_mut();
    let max_bytes = pixels.len() / 8;

    if full_data.len() > max_bytes {
        return Err(format!(
            "Data terlalu besar untuk LSB! Butuh {} byte, kapasitas gambar hanya {} byte. Gunakan `--method eof` untuk menampung file ukuran bebas.",
            full_data.len(),
            max_bytes
        ));
    }

    let mut pixel_idx = 0;
    for &byte in &full_data {
        for bit_pos in (0..8).rev() {
            let bit = (byte >> bit_pos) & 1;
            pixels[pixel_idx] = (pixels[pixel_idx] & 0b1111_1110) | bit;
            pixel_idx += 1;
        }
    }

    rgb.save(output_path)
        .map_err(|e| format!("Gagal menyimpan gambar output: {e}"))?;

    Ok(full_data.len())
}

/// Menempelkan container `STEGCTF1` di akhir file pembawa (berlaku untuk SEMUA ekstensi file).
fn hide_eof(
    input_path: &Path,
    output_path: &Path,
    secret: &SecretInput,
    key: Option<&str>,
) -> Result<usize, String> {
    let mut carrier = fs::read(input_path)
        .map_err(|e| format!("Gagal membaca file pembawa '{}': {e}", input_path.display()))?;
    let container = pack_container(MAGIC_EOF, secret, key)?;
    let written = container.len();
    carrier.extend_from_slice(&container);

    fs::write(output_path, carrier)
        .map_err(|e| format!("Gagal menyimpan file output '{}': {e}", output_path.display()))?;
    Ok(written)
}

/// Membaca bit LSB dari slice pixel menjadi kumpulan byte.
fn read_lsb_bytes(pixels: &[u8], start_byte_idx: usize, count: usize) -> Result<Vec<u8>, String> {
    let start_bit = start_byte_idx * 8;
    let needed_pixels = start_bit.saturating_add(count.saturating_mul(8));
    if needed_pixels > pixels.len() {
        return Err("Data LSB melebihi ukuran gambar".to_string());
    }

    let mut result = Vec::with_capacity(count);
    for byte_i in 0..count {
        let mut val: u8 = 0;
        let base = start_bit + byte_i * 8;
        for bit_i in 0..8 {
            let lsb = pixels[base + bit_i] & 1;
            val = (val << 1) | lsb;
        }
        result.push(val);
    }
    Ok(result)
}

/// Mengekstrak pesan atau file tersembunyi (otomatis mendeteksi EOF atau LSB).
pub fn extract(
    input_path: &Path,
    key: Option<&str>,
    method: Method,
) -> Result<(&'static str, ExtractedSecret), String> {
    match method {
        Method::Eof => extract_eof(input_path, key).map(|s| ("EOF", s)),
        Method::Lsb => extract_lsb(input_path, key).map(|s| ("LSB", s)),
        Method::Auto => {
            if let Ok(secret) = extract_eof(input_path, key) {
                return Ok(("EOF", secret));
            }
            if is_lossless_lsb_ext(input_path) || image::open(input_path).is_ok() {
                if let Ok(secret) = extract_lsb(input_path, key) {
                    return Ok(("LSB", secret));
                }
            }
            Err(
                "Tidak ditemukan container STEG/STEGCTF1. Untuk soal CTF eksternal coba `--raw` atau `inspect`."
                    .to_string(),
            )
        }
    }
}

fn extract_eof(input_path: &Path, key: Option<&str>) -> Result<ExtractedSecret, String> {
    let data = fs::read(input_path)
        .map_err(|e| format!("Gagal membaca file '{}': {e}", input_path.display()))?;

    let marker_idx = data
        .windows(MAGIC_EOF.len())
        .rposition(|w| w == MAGIC_EOF)
        .ok_or_else(|| "Marker EOF `STEGCTF1` tidak ditemukan".to_string())?;

    let slice = &data[marker_idx..];
    let (kind, name_len, payload_len) = parse_header(slice, MAGIC_EOF)?;
    let expected_total = EOF_HEADER_LEN
        .checked_add(name_len)
        .and_then(|v| v.checked_add(payload_len))
        .ok_or_else(|| "Ukuran container EOF overflow".to_string())?;

    if slice.len() != expected_total {
        return Err("Ukuran container EOF tidak cocok dengan akhir file".to_string());
    }

    let name_start = EOF_HEADER_LEN;
    let payload_start = name_start + name_len;
    decode_body(
        kind,
        &slice[name_start..payload_start],
        &slice[payload_start..],
        key,
    )
}

fn extract_lsb(input_path: &Path, key: Option<&str>) -> Result<ExtractedSecret, String> {
    let img = image::open(input_path).map_err(|e| format!("Gagal membuka gambar: {e}"))?;
    let rgb = img.to_rgb8();
    let pixels = rgb.as_raw();

    let first_4 = read_lsb_bytes(pixels, 0, 4)?;
    if first_4.as_slice() == MAGIC_LSB {
        let header = read_lsb_bytes(pixels, 0, LSB_HEADER_LEN)?;
        let (kind, name_len, payload_len) = parse_header(&header, MAGIC_LSB)?;
        let body_len = name_len
            .checked_add(payload_len)
            .ok_or_else(|| "Ukuran payload LSB overflow".to_string())?;
        let body = read_lsb_bytes(pixels, LSB_HEADER_LEN, body_len)?;
        return decode_body(kind, &body[..name_len], &body[name_len..], key);
    }

    // Fallback kompatibilitas format lama: [4-byte u32 BE panjang] + [teks UTF-8]
    let msg_len = u32::from_be_bytes([first_4[0], first_4[1], first_4[2], first_4[3]]) as usize;
    let max_payload = (pixels.len() / 8).saturating_sub(4);
    if msg_len == 0 || msg_len > max_payload {
        return Err(format!(
            "Header panjang tidak valid ({msg_len} byte). Coba mode `--raw` untuk challenge CTF eksternal."
        ));
    }

    let raw_payload = read_lsb_bytes(pixels, 4, msg_len)?;
    decode_body(0, &[], &raw_payload, key)
}

/// Mode CTF eksternal: dump N byte mentah dari bit LSB gambar (tanpa header panjang).
pub fn extract_raw_lsb(input_path: &Path, max_bytes: usize) -> Result<String, String> {
    let img = image::open(input_path).map_err(|e| format!("Gagal membuka gambar: {e}"))?;
    let rgb = img.to_rgb8();
    let pixels = rgb.as_raw();

    let count = max_bytes.min(pixels.len() / 8);
    let raw = read_lsb_bytes(pixels, 0, count)?;

    let preview: String = raw
        .into_iter()
        .map(|b| if b.is_ascii_graphic() || b == b' ' || b == b'\n' { b as char } else { '.' })
        .collect();
    Ok(preview)
}

/// Mendeteksi tipe file berdasarkan Magic Bytes (mendukung gambar, dokumen, arsip, audio/video, executable).
pub fn detect_magic(data: &[u8]) -> &'static str {
    if data.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        "PNG"
    } else if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        "JPEG"
    } else if data.starts_with(b"BM") {
        "BMP"
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        "GIF"
    } else if data.len() >= 12 && data.starts_with(b"RIFF") && &data[8..12] == b"WEBP" {
        "WEBP"
    } else if data.len() >= 12 && data.starts_with(b"RIFF") && &data[8..12] == b"WAVE" {
        "WAV"
    } else if data.starts_with(b"II*\0") || data.starts_with(b"MM\0*") {
        "TIFF"
    } else if data.starts_with(b"%PDF-") {
        "PDF"
    } else if data.starts_with(b"ID3") || (data.len() >= 2 && data[0] == 0xFF && (data[1] & 0xE0) == 0xE0) {
        "MP3"
    } else if data.len() >= 8 && &data[4..8] == b"ftyp" {
        "MP4 / MOV"
    } else if data.starts_with(&[0x50, 0x4B, 0x03, 0x04]) {
        "ZIP / DOCX / APK"
    } else if data.starts_with(b"Rar!\x1A\x07") {
        "RAR"
    } else if data.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        "7Z"
    } else if data.starts_with(b"\x7FELF") {
        "ELF (Linux Executable)"
    } else if data.starts_with(b"MZ") {
        "PE / EXE / DLL"
    } else if std::str::from_utf8(data).is_ok() && !data.is_empty() {
        "Teks UTF-8 / ASCII"
    } else {
        "Tidak dikenal (Binary)"
    }
}

/// Memeriksa magic bytes, container STEGCTF1, chunk PNG (`tEXt`), segmen JPEG (`COM`/`APP1`), dan data setelah EOF.
pub fn inspect_file(
    input_path: &Path,
    dump_eof_path: Option<&Path>,
    dump_com_path: Option<&Path>,
) -> Result<(), String> {
    let data = fs::read(input_path).map_err(|e| format!("Gagal membaca file: {e}"))?;
    let magic = detect_magic(&data);

    ui::print_card_top("HASIL INSPEKSI FILE (CTF STEGO INSPECTOR)");
    ui::print_kv("File", &input_path.display().to_string());
    ui::print_kv("Ukuran", &format!("{} byte", data.len()));
    ui::print_kv("Magic Bytes", magic);

    if let Ok(img) = image::open(input_path) {
        let cap = (img.width() as usize * img.height() as usize * 3) / 8;
        ui::print_kv("Dimensi", &format!("{}x{} px", img.width(), img.height()));
        ui::print_kv("Kapasitas LSB", &format!("~{} byte (RGB)", cap));
    }

    if let Some(pos) = data.windows(MAGIC_EOF.len()).rposition(|w| w == MAGIC_EOF) {
        if let Ok((kind, name_len, payload_len)) = parse_header(&data[pos..], MAGIC_EOF) {
            let tipe = if kind == 0 { "Teks" } else { "File" };
            let name = String::from_utf8_lossy(
                data.get(pos + EOF_HEADER_LEN..pos + EOF_HEADER_LEN + name_len)
                    .unwrap_or(&[]),
            );
            ui::print_kv_warn(
                "Stego EOF",
                &format!(
                    "Terdeteksi container STEGCTF1 ({tipe}, nama='{}', payload={payload_len} byte)",
                    if name.is_empty() { "-" } else { &name }
                ),
            );
        }
    }

    if magic == "PNG" {
        inspect_png_chunks(&data);
    } else if magic == "JPEG" {
        inspect_jpeg_segments(&data, dump_com_path)?;
    }

    if let Some(eof_offset) = find_eof_offset(&data, magic) {
        let trailing = &data[eof_offset..];
        if trailing.is_empty() {
            ui::print_kv("Trailing EOF", "Bersih (tidak ada data setelah EOF)");
        } else {
            ui::print_kv_warn(
                "Trailing EOF",
                &format!(
                    "DITEMUKAN {} byte tambahan setelah EOF (offset {eof_offset})!",
                    trailing.len()
                ),
            );
            ui::print_kv("Magic EOF", detect_magic(trailing));

            let preview_len = trailing.len().min(90);
            let preview: String = trailing[..preview_len]
                .iter()
                .map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' })
                .collect();
            ui::print_kv("Preview EOF", &preview);

            if let Some(out) = dump_eof_path {
                fs::write(out, trailing)
                    .map_err(|e| format!("Gagal menyimpan dump EOF: {e}"))?;
                ui::print_kv("Dump EOF", &format!("Tersimpan ke {}", out.display()));
            }
        }
    }

    ui::print_card_bottom();
    Ok(())
}

/// Mengubah string hex menjadi bytes jika seluruhnya valid hex berjumlah genap.
fn try_decode_hex(bytes: &[u8]) -> Option<Vec<u8>> {
    let trimmed = std::str::from_utf8(bytes).ok()?.trim();
    if trimmed.is_empty() || trimmed.len() % 2 != 0 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    for i in (0..trimmed.len()).step_by(2) {
        let val = u8::from_str_radix(&trimmed[i..i + 2], 16).ok()?;
        out.push(val);
    }
    Some(out)
}

/// Memeriksa segmen metadata JPEG seperti `COM` (FF FE) dan `APP1` (FF E1).
fn inspect_jpeg_segments(data: &[u8], dump_com_path: Option<&Path>) -> Result<(), String> {
    let mut i = 0;
    let mut found_meta = false;

    while i + 1 < data.len() {
        if data[i] != 0xFF {
            i += 1;
            continue;
        }
        let marker = data[i + 1];
        if marker == 0x00 || marker == 0xFF {
            i += 1;
            continue;
        }
        if marker == 0xD8 || (0xD0..=0xD7).contains(&marker) {
            i += 2;
            continue;
        }
        if marker == 0xD9 || marker == 0xDA {
            break;
        }
        if i + 4 > data.len() {
            break;
        }

        let seg_len = u16::from_be_bytes([data[i + 2], data[i + 3]]) as usize;
        if seg_len < 2 || i + 2 + seg_len > data.len() {
            break;
        }
        let payload = &data[i + 4..i + 2 + seg_len];

        if marker == 0xFE {
            found_meta = true;
            let preview: String = payload
                .iter()
                .take(70)
                .map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' })
                .collect();
            ui::print_kv_warn("JPEG [COM]", &format!("{} byte: {preview}", payload.len()));

            if let Some(decoded) = try_decode_hex(payload) {
                let dec_preview: String = decoded
                    .iter()
                    .take(70)
                    .map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { ' ' })
                    .collect();
                ui::print_kv(
                    "COM (Hex->)",
                    &format!("{} byte terdekode -> {}", decoded.len(), dec_preview.trim()),
                );
                if let Some(out) = dump_com_path {
                    fs::write(out, &decoded)
                        .map_err(|e| format!("Gagal menyimpan dump COM: {e}"))?;
                    ui::print_kv(
                        "Dump COM",
                        &format!("Tersimpan (hex decoded) ke {}", out.display()),
                    );
                }
            } else if let Some(out) = dump_com_path {
                fs::write(out, payload)
                    .map_err(|e| format!("Gagal menyimpan dump COM: {e}"))?;
                ui::print_kv("Dump COM", &format!("Tersimpan ke {}", out.display()));
            }
        } else if marker == 0xE1 {
            found_meta = true;
            let preview: String = payload
                .iter()
                .take(70)
                .map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' })
                .collect();
            ui::print_kv("JPEG [APP1]", &format!("{} byte: {preview}", payload.len()));
        }

        i += 2 + seg_len;
    }

    if !found_meta {
        ui::print_kv("JPEG [Meta]", "Tidak ada segmen COM/APP1");
    }
    Ok(())
}

/// Membaca chunk PNG untuk mencari metadata `tEXt` yang sering berisi flag CTF.
fn inspect_png_chunks(data: &[u8]) {
    let mut pos = 8;
    let mut found_text = false;

    while pos + 12 <= data.len() {
        let len = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        let chunk_type = std::str::from_utf8(&data[pos + 4..pos + 8]).unwrap_or("????");
        let data_start = pos + 8;
        let data_end = data_start.saturating_add(len);

        if data_end + 4 > data.len() {
            break;
        }

        if chunk_type == "tEXt" {
            found_text = true;
            let text_bytes = &data[data_start..data_end];
            let text = String::from_utf8_lossy(text_bytes).replace('\0', " = ");
            ui::print_kv_warn("PNG [tEXt]", &text);
        }

        pos = data_end + 4;
        if chunk_type == "IEND" {
            break;
        }
    }

    if !found_text {
        ui::print_kv("PNG [tEXt]", "Tidak ada metadata teks");
    }
}

/// Mencari posisi akhir resmi file PNG (`IEND`), JPEG (`FF D9`), atau PDF (`%%EOF`).
fn find_eof_offset(data: &[u8], magic: &str) -> Option<usize> {
    match magic {
        "PNG" => {
            let iend = [0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82];
            data.windows(iend.len())
                .position(|w| w == iend)
                .map(|idx| idx + iend.len())
        }
        "JPEG" => data
            .windows(2)
            .rposition(|w| w == [0xFF, 0xD9])
            .map(|idx| idx + 2),
        "PDF" => data.windows(5).rposition(|w| w == b"%%EOF").map(|idx| {
            let mut end = idx + 5;
            while end < data.len() && (data[end] == b'\r' || data[end] == b'\n') {
                end += 1;
            }
            end
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{Rgb, RgbImage};

    #[test]
    fn test_xor_roundtrip() {
        let secret = b"CTF{halo_rust_stego}";
        let enc = xor_bytes(secret, "kunci123");
        assert_ne!(enc, secret);
        let dec = xor_bytes(&enc, "kunci123");
        assert_eq!(dec, secret);
    }

    #[test]
    fn test_lsb_hide_and_extract_text_and_file() {
        let tmp_dir = std::env::temp_dir();
        let in_path = tmp_dir.join("stego_test_in_v2.png");
        let out_bmp = tmp_dir.join("stego_test_out_v2.bmp");
        let out_png = tmp_dir.join("stego_test_file_v2.png");

        let img = RgbImage::from_pixel(64, 64, Rgb([120, 200, 60]));
        img.save(&in_path).unwrap();

        // Uji teks ke BMP
        let flag = SecretInput::Text("CTF{belajar_rust_steganography}".to_string());
        hide(&in_path, &out_bmp, &flag, Some("rahasia"), Method::Auto).unwrap();
        match extract(&out_bmp, Some("rahasia"), Method::Auto).unwrap() {
            ("LSB", ExtractedSecret::Text(txt)) => assert_eq!(txt, "CTF{belajar_rust_steganography}"),
            _ => panic!("Harusnya mengekstrak teks via LSB"),
        }

        // Uji file biner sembarang ke PNG
        let dummy_zip = vec![0x50, 0x4B, 0x03, 0x04, 1, 2, 3, 4, 5];
        let secret_file = SecretInput::File {
            name: "flag.zip".to_string(),
            data: dummy_zip.clone(),
        };
        hide(&in_path, &out_png, &secret_file, Some("kunci"), Method::Lsb).unwrap();
        match extract(&out_png, Some("kunci"), Method::Auto).unwrap() {
            ("LSB", ExtractedSecret::File { name, data }) => {
                assert_eq!(name, "flag.zip");
                assert_eq!(data, dummy_zip);
            }
            _ => panic!("Harusnya mengekstrak file via LSB"),
        }

        let _ = fs::remove_file(in_path);
        let _ = fs::remove_file(out_bmp);
        let _ = fs::remove_file(out_png);
    }

    #[test]
    fn test_eof_hide_and_extract_any_extension() {
        let tmp_dir = std::env::temp_dir();
        let carrier_pdf = tmp_dir.join("stego_carrier.pdf");
        let out_pdf = tmp_dir.join("stego_out.pdf");

        fs::write(&carrier_pdf, b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n").unwrap();

        let payload_bytes = b"print('CTF{pdf_dan_py_bisa}')".to_vec();
        let secret = SecretInput::File {
            name: "solve.py".to_string(),
            data: payload_bytes.clone(),
        };

        let (mode, _) = hide(&carrier_pdf, &out_pdf, &secret, Some("pass"), Method::Auto).unwrap();
        assert_eq!(mode, "EOF");

        match extract(&out_pdf, Some("pass"), Method::Auto).unwrap() {
            ("EOF", ExtractedSecret::File { name, data }) => {
                assert_eq!(name, "solve.py");
                assert_eq!(data, payload_bytes);
            }
            _ => panic!("Harusnya mengekstrak file via EOF"),
        }

        let _ = fs::remove_file(carrier_pdf);
        let _ = fs::remove_file(out_pdf);
    }
}
