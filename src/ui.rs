use std::io::{self, IsTerminal};

fn use_color() -> bool {
    std::env::var_os("NO_COLOR").is_none() && io::stdout().is_terminal()
}

pub fn cyan(text: &str) -> String {
    if use_color() {
        format!("\x1b[36;1m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

pub fn green(text: &str) -> String {
    if use_color() {
        format!("\x1b[32;1m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

pub fn yellow(text: &str) -> String {
    if use_color() {
        format!("\x1b[33;1m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

pub fn red(text: &str) -> String {
    if use_color() {
        format!("\x1b[31;1m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

pub fn dim(text: &str) -> String {
    if use_color() {
        format!("\x1b[90m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

pub fn bold(text: &str) -> String {
    if use_color() {
        format!("\x1b[1m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

pub fn print_banner() {
    let art = r#"
  ____ _____ _____ ____  ___     ____ _____ _____
 / ___|_   _| ____/ ___|/ _ \   / ___|_   _|  ___|
 \___ \ | | |  _|| |  _| | | | | |     | | | |_
  ___) || | | |__| |_| | |_| | | |___  | | |  _|
 |____/ |_| |_____\____|\___/   \____| |_| |_|"#;

    println!("{}", cyan(art));
    println!(
        "  {} {}",
        bold("Tool Steganography & Forensics CTF"),
        dim(concat!("v", env!("CARGO_PKG_VERSION")))
    );
    println!(
        "  {}",
        dim("Mendukung semua ekstensi file (LSB, EOF, PNG tEXt, & JPEG COM)")
    );
    println!();
}

pub fn print_ok(msg: &str) {
    println!("{} {}", green("[+]"), msg);
}

pub fn print_err(msg: &str) {
    eprintln!("{} {}", red("[-]"), msg);
}

pub fn print_card_top(title: &str) {
    let line = "═".repeat(58);
    println!("{}", cyan(&format!("╔{line}╗")));
    println!("{} {:<56} {}", cyan("║"), bold(title), cyan("║"));
    println!("{}", cyan(&format!("╠{line}╣")));
}

pub fn print_card_bottom() {
    let line = "═".repeat(58);
    println!("{}", cyan(&format!("╚{line}╝")));
}

pub fn print_kv(label: &str, value: &str) {
    println!("{} {:<14}: {}", cyan("│"), bold(label), value);
}

pub fn print_kv_warn(label: &str, value: &str) {
    println!("{} {:<14}: {}", cyan("│"), yellow(label), yellow(value));
}

pub fn print_home() {
    print_banner();
    print_card_top("MODE INTERAKTIF STEGO_CTF (TANPA KETIK .EXE LAGI)");
    println!("{} {}", cyan("│"), bold("Bantuan & Navigasi:"));
    println!("{}   {} / {}     Tampilkan daftar perintah & opsi lengkap", cyan("│"), cyan("-h"), cyan("--help"));
    println!("{}   {} / {}  Tampilkan versi tool", cyan("│"), cyan("-V"), cyan("--version"));
    println!("{}   {}         Buka panduan langkah demi langkah CTF", cyan("│"), cyan("panduan"));
    println!("{}   {} / {}  Lihat isi folder / pindah folder", cyan("│"), cyan("ls"), cyan("cd <DIR>"));
    println!("{}   {} / {}    Bersihkan layar / keluar dari tool", cyan("│"), cyan("clear"), cyan("keluar"));
    println!("{}", cyan("│"));
    println!("{} {}", cyan("│"), bold("Inspeksi & Forensics (Cek File):"));
    println!("{}   {}            Shortcut langsung cek file", cyan("│"), cyan("-i <FILE>"));
    println!("{}   {}    Analisis magic, metadata, EOF, JPEG COM", cyan("│"), cyan("inspect -i <FILE>"));
    println!("{}   {}  Simpan isi JPEG COM (otomatis decode hex)", cyan("│"), cyan("inspect -i <FILE> --dump-com <OUT>"));
    println!("{}   {}  Simpan data tersembunyi setelah EOF", cyan("│"), cyan("inspect -i <FILE> --dump-eof <OUT>"));
    println!("{}", cyan("│"));
    println!("{} {}", cyan("│"), bold("Sembunyikan Data (Hide):"));
    println!("{}   {}      Sembunyikan pesan teks", cyan("│"), cyan("hide -i <IN> -o <OUT> -m \"<TEKS>\""));
    println!("{}   {}      Sembunyikan file apapun (.zip/.py/dll)", cyan("│"), cyan("hide -i <IN> -o <OUT> -f <FILE>"));
    println!("{}   {}            Tambah sandi XOR / paksa mode lsb|eof", cyan("│"), dim("[-k <SANDI>] [--method auto|lsb|eof]"));
    println!("{}", cyan("│"));
    println!("{} {}", cyan("│"), bold("Ambil Data (Extract):"));
    println!("{}   {}             Ekstrak pesan atau file tersembunyi", cyan("│"), cyan("extract -i <FILE>"));
    println!("{}   {}   Ekstrak dengan sandi & simpan ke <OUT>", cyan("│"), cyan("extract -i <FILE> -k <SANDI> -o <OUT>"));
    println!("{}   {}  Baca byte LSB mentah (soal CTF luar)", cyan("│"), cyan("extract -i <FILE> --raw --bytes 256"));
    print_card_bottom();
    println!();
    println!(
        "Ketik perintah langsung di prompt {} (misal: {} atau {}).",
        cyan("stego_ctf>"),
        yellow("inspect -i soal.jpg"),
        yellow("-h")
    );
}

pub fn print_panduan() {
    print_card_top("PANDUAN & CHEATSHEET CTF (BAHASA INDONESIA)");
    println!("{} {}", cyan("│"), bold("1. ALUR MEMECAHKAN SOAL CTF STEGO / FORENSICS:"));
    println!("{}    a) Cek isi file dulu:", cyan("│"));
    println!("{}       inspect -i <file_soal>", cyan("│"));
    println!("{}    b) Jika ada 'JPEG [COM]' -> ekstrak dengan:", cyan("│"));
    println!("{}       inspect -i <file> --dump-com kunci.pem", cyan("│"));
    println!("{}    c) Jika ada 'Trailing EOF' -> ekstrak dengan:", cyan("│"));
    println!("{}       inspect -i <file> --dump-eof sisa.bin", cyan("│"));
    println!("{}    d) Jika gambar PNG/BMP tanpa petunjuk -> cek LSB mentah:", cyan("│"));
    println!("{}       extract -i <file.png> --raw --bytes 256", cyan("│"));
    println!("{}", cyan("│"));
    println!("{} {}", cyan("│"), bold("2. CARA MENYEMBUNYIKAN PESAN / FILE SENDIRI:"));
    println!("{}    - Teks ke PNG (mode otomatis LSB):", cyan("│"));
    println!("{}      hide -i in.png -o out.png -m \"CTF{{ok}}\"", cyan("│"));
    println!("{}    - File apapun ke ekstensi apapun (mode otomatis EOF):", cyan("│"));
    println!("{}      hide -i foto.jpg -o out.jpg -f data.zip -k pass", cyan("│"));
    println!("{}", cyan("│"));
    println!("{} {}", cyan("│"), bold("3. CARA MENGAMBIL DATA DARI HASIL TOOL INI:"));
    println!("{}      extract -i out.jpg -k pass", cyan("│"));
    println!("{}", cyan("│"));
    println!("{} {}", cyan("│"), bold("4. PEMILIHAN MODE OTOMATIS (--method auto):"));
    println!("{}    - LSB : .png, .bmp, .tif, .tiff, .tga, .qoi (lossless)", cyan("│"));
    println!("{}    - EOF : .jpg, .pdf, .mp3, .mp4, .wav, .zip, .exe, dll.", cyan("│"));
    print_card_bottom();
    println!();
    println!(
        "Tips: Tambahkan {} setelah perintah untuk bantuan detail (contoh: {}).",
        yellow("-h"),
        cyan("hide -h")
    );
}
