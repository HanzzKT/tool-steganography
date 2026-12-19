mod stego;
mod ui;

use clap::{ArgAction, Parser, Subcommand, ValueEnum};
use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process;
use stego::{ExtractedSecret, Method};

const ROOT_HELP_TEMPLATE: &str = "\
{before-help}{about-with-newline}
PENGGUNAAN:
  {usage}

{all-args}{after-help}
";

const SUB_HELP_TEMPLATE: &str = "\
{about-with-newline}
PENGGUNAAN:
  {usage}

{all-args}{after-help}
";

#[derive(Clone, Copy, ValueEnum)]
enum CliMethod {
    /// Otomatis: LSB untuk gambar lossless (.png/.bmp/.tiff/.tga), EOF untuk ekstensi lainnya
    Auto,
    /// Paksa sisipkan ke pixel gambar lossless (LSB)
    Lsb,
    /// Paksa tempelkan di akhir file (berlaku untuk semua ekstensi file)
    Eof,
}

impl From<CliMethod> for Method {
    fn from(val: CliMethod) -> Self {
        match val {
            CliMethod::Auto => Method::Auto,
            CliMethod::Lsb => Method::Lsb,
            CliMethod::Eof => Method::Eof,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "stego_ctf",
    version,
    about = "Tool Steganography & Forensics CTF untuk semua ekstensi file",
    disable_help_flag = true,
    disable_version_flag = true,
    disable_help_subcommand = true,
    subcommand_help_heading = "PERINTAH",
    subcommand_value_name = "PERINTAH",
    next_help_heading = "OPSI",
    help_template = ROOT_HELP_TEMPLATE,
    after_help = "RINGKASAN FLAG TIAP PERINTAH:\n  -h / --help                                Tampilkan bantuan ini (atau <perintah> -h)\n  -V / --version                             Tampilkan versi tool\n  -i <FILE>                                  Shortcut langsung inspect file target\n  inspect -i <FILE> [--dump-com <OUT>] [--dump-eof <OUT>]\n  hide    -i <IN> -o <OUT> (-m <TEKS> | -f <FILE>) [-k <SANDI>] [--method auto|lsb|eof]\n  extract -i <FILE> [-o <OUT>] [-k <SANDI>] [--method auto|lsb|eof] [--raw --bytes 256]\n  panduan                                    Tampilkan tutorial lengkap CTF Bahasa Indonesia"
)]
struct Cli {
    /// Tampilkan bantuan ini (gunakan pada perintah tertentu untuk detail)
    #[arg(short = 'h', long = "help", action = ArgAction::Help, global = true)]
    help: Option<bool>,

    /// Tampilkan versi aplikasi
    #[arg(short = 'V', long = "version", action = ArgAction::Version)]
    version: Option<bool>,

    /// Shortcut langsung untuk inspect file target (sama dengan `inspect -i <FILE>`)
    #[arg(short = 'i', long = "input", value_name = "FILE")]
    input: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Sembunyikan pesan teks ATAU file apapun ke dalam file pembawa ekstensi apapun
    #[command(
        help_template = SUB_HELP_TEMPLATE,
        next_help_heading = "OPSI",
        after_help = "CONTOH:\n  hide -i cover.png -o stego.png -m \"CTF{rahasia}\"\n  hide -i foto.jpg -o stego.jpg -f secret.zip -k kunci123"
    )]
    Hide {
        /// File pembawa asli (.png, .jpg, .pdf, .mp3, .mp4, .zip, dll.)
        #[arg(short, long, value_name = "FILE")]
        input: PathBuf,

        /// File output hasil steganography
        #[arg(short, long, value_name = "FILE")]
        output: PathBuf,

        /// Pesan teks yang ingin disembunyikan (pilih --message ATAU --file)
        #[arg(short, long, value_name = "TEKS", conflicts_with = "file", required_unless_present = "file")]
        message: Option<String>,

        /// File rahasia ekstensi apa saja (.txt, .zip, .pdf, .py, dll.)
        #[arg(short, long, value_name = "FILE", conflicts_with = "message", required_unless_present = "message")]
        file: Option<PathBuf>,

        /// Opsional: kata sandi XOR untuk mengenkripsi data sebelum ditanam
        #[arg(short, long, value_name = "SANDI")]
        key: Option<String>,

        /// Metode penyisipan: auto, lsb, atau eof
        #[arg(long, value_enum, default_value_t = CliMethod::Auto, value_name = "METODE")]
        method: CliMethod,
    },

    /// Ekstrak pesan teks atau file tersembunyi (mendukung LSB dan EOF semua ekstensi)
    #[command(
        help_template = SUB_HELP_TEMPLATE,
        next_help_heading = "OPSI",
        after_help = "CONTOH:\n  extract -i stego.jpg -k kunci123\n  extract -i soal_ctf.png --raw --bytes 256"
    )]
    Extract {
        /// File hasil stego yang ingin diekstrak
        #[arg(short, long, value_name = "FILE")]
        input: PathBuf,

        /// Opsional: path simpan hasil ekstrak (default: pakai nama file asli)
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,

        /// Kata sandi XOR jika saat hide memakai --key
        #[arg(short, long, value_name = "SANDI")]
        key: Option<String>,

        /// Metode ekstraksi: auto, lsb, atau eof
        #[arg(long, value_enum, default_value_t = CliMethod::Auto, value_name = "METODE")]
        method: CliMethod,

        /// Mode raw LSB (untuk soal CTF eksternal tanpa header panjang)
        #[arg(long, default_value_t = false)]
        raw: bool,

        /// Jumlah byte yang dibaca pada mode --raw
        #[arg(long, default_value_t = 128, value_name = "JUMLAH")]
        bytes: usize,
    },

    /// Periksa magic bytes, metadata PNG/JPEG, container STEGCTF1, dan trailing EOF
    #[command(
        help_template = SUB_HELP_TEMPLATE,
        next_help_heading = "OPSI",
        after_help = "CONTOH:\n  inspect -i soal.jpg\n  inspect -i soal.jpg --dump-com kunci.pem\n  inspect -i soal.png --dump-eof sisa.bin"
    )]
    Inspect {
        /// File target ekstensi apa saja yang akan dianalisis
        #[arg(short, long, value_name = "FILE")]
        input: PathBuf,

        /// Opsional: simpan trailing bytes setelah EOF ke file baru
        #[arg(long, value_name = "FILE")]
        dump_eof: Option<PathBuf>,

        /// Opsional: simpan segmen JPEG Comment (COM) ke file (otomatis decode hex)
        #[arg(long, value_name = "FILE")]
        dump_com: Option<PathBuf>,
    },

    /// Tampilkan panduan & cheatsheet lengkap pemecahan soal CTF (Bahasa Indonesia)
    #[command(visible_aliases = ["bantuan", "tutorial", "help"])]
    Panduan,
}

fn execute_command(command: Commands) -> Result<(), String> {
    match command {
        Commands::Panduan => {
            ui::print_panduan();
            Ok(())
        }
        Commands::Hide {
            input,
            output,
            message,
            file,
            key,
            method,
        } => stego::load_secret_input(message, file).and_then(|secret| {
            stego::hide(&input, &output, &secret, key.as_deref(), method.into()).map(
                |(used, len)| {
                    ui::print_ok(&format!(
                        "Berhasil menyembunyikan {len} byte (mode {used}) ke {}",
                        output.display()
                    ));
                },
            )
        }),
        Commands::Extract {
            input,
            output,
            key,
            method,
            raw,
            bytes,
        } => {
            if raw {
                stego::extract_raw_lsb(&input, bytes).map(|preview| {
                    ui::print_ok(&format!("Raw LSB ({bytes} byte pertama):"));
                    println!("{preview}");
                })
            } else {
                stego::extract(&input, key.as_deref(), method.into()).and_then(|(used, secret)| {
                    match secret {
                        ExtractedSecret::Text(msg) => {
                            if let Some(out) = output {
                                fs::write(&out, msg.as_bytes())
                                    .map_err(|e| format!("Gagal menyimpan output: {e}"))?;
                                ui::print_ok(&format!(
                                    "Pesan teks ({used}) disimpan ke {}",
                                    out.display()
                                ));
                            } else {
                                ui::print_ok(&format!("Pesan ditemukan ({used}): {msg}"));
                            }
                            Ok(())
                        }
                        ExtractedSecret::File { name, data } => {
                            let target = output.unwrap_or_else(|| PathBuf::from(&name));
                            fs::write(&target, &data)
                                .map_err(|e| format!("Gagal menyimpan file: {e}"))?;
                            ui::print_ok(&format!(
                                "File '{}' ({} byte, mode {used}) diekstrak ke {}",
                                name,
                                data.len(),
                                target.display()
                            ));
                            Ok(())
                        }
                    }
                })
            }
        }
        Commands::Inspect {
            input,
            dump_eof,
            dump_com,
        } => stego::inspect_file(&input, dump_eof.as_deref(), dump_com.as_deref()),
    }
}

/// Memecah baris perintah interaktif dengan dukungan tanda kutip `"..."` dan `'...'`.
fn split_shell_args(line: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut in_token = false;

    for ch in line.chars() {
        match quote {
            Some(q) if ch == q => {
                quote = None;
            }
            Some(_) => {
                current.push(ch);
            }
            None if ch == '"' || ch == '\'' => {
                quote = Some(ch);
                in_token = true;
            }
            None if ch.is_whitespace() => {
                if in_token {
                    args.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            None => {
                current.push(ch);
                in_token = true;
            }
        }
    }

    if quote.is_some() {
        return Err("Tanda kutip belum ditutup".to_string());
    }
    if in_token {
        args.push(current);
    }
    Ok(args)
}

fn list_current_dir() -> Result<(), String> {
    let cwd = env::current_dir().map_err(|e| format!("Gagal membaca folder aktif: {e}"))?;
    println!("Folder: {}", ui::cyan(&cwd.display().to_string()));
    let mut entries: Vec<_> = fs::read_dir(&cwd)
        .map_err(|e| format!("Gagal membaca isi folder: {e}"))?
        .filter_map(|e| e.ok())
        .collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let name = entry.file_name().to_string_lossy().to_string();
        if let Ok(meta) = entry.metadata() {
            if meta.is_dir() {
                println!("  [DIR]  {}", ui::cyan(&name));
            } else {
                println!("  {:>8} B  {}", meta.len(), name);
            }
        }
    }
    Ok(())
}

fn run_interactive_shell() {
    ui::print_home();

    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut line = String::new();

    loop {
        println!();
        print!("{} ", ui::cyan("stego_ctf>"));
        let _ = io::stdout().flush();

        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break, // EOF
            Ok(_) => {}
            Err(e) => {
                ui::print_err(&format!("Gagal membaca input: {e}"));
                break;
            }
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let parts = match split_shell_args(trimmed) {
            Ok(p) if !p.is_empty() => p,
            Ok(_) => continue,
            Err(e) => {
                ui::print_err(&e);
                continue;
            }
        };

        let first = parts[0].to_ascii_lowercase();
        match first.as_str() {
            "exit" | "quit" | "keluar" => {
                ui::print_ok("Sampai jumpa! Keluar dari mode interaktif.");
                break;
            }
            "clear" | "cls" => {
                print!("\x1b[2J\x1b[H");
                let _ = io::stdout().flush();
                ui::print_home();
                continue;
            }
            "ls" | "dir" => {
                if let Err(e) = list_current_dir() {
                    ui::print_err(&e);
                }
                continue;
            }
            "pwd" => {
                match env::current_dir() {
                    Ok(dir) => println!("{}", dir.display()),
                    Err(e) => ui::print_err(&format!("Gagal membaca folder aktif: {e}")),
                }
                continue;
            }
            "cd" => {
                let Some(target) = parts.get(1) else {
                    ui::print_err("Pemakaian: cd <FOLDER>");
                    continue;
                };
                if let Err(e) = env::set_current_dir(target) {
                    ui::print_err(&format!("Gagal pindah ke '{target}': {e}"));
                } else if let Ok(dir) = env::current_dir() {
                    ui::print_ok(&format!("Folder aktif: {}", dir.display()));
                }
                continue;
            }
            _ => {}
        }

        // Izinkan user mengetik nama binary atau langsung perintah/flag-nya
        let mut argv = Vec::with_capacity(parts.len() + 1);
        argv.push("stego_ctf".to_string());
        if first == "stego_ctf" || first == "stego_ctf.exe" {
            argv.extend(parts.into_iter().skip(1));
        } else {
            argv.extend(parts);
        }

        match Cli::try_parse_from(argv) {
            Ok(parsed) => {
                let cmd = match (parsed.command, parsed.input) {
                    (Some(c), _) => c,
                    (None, Some(path)) => Commands::Inspect {
                        input: path,
                        dump_eof: None,
                        dump_com: None,
                    },
                    (None, None) => {
                        ui::print_home();
                        continue;
                    }
                };
                if let Err(err) = execute_command(cmd) {
                    ui::print_err(&err);
                }
            }
            Err(err) => {
                let _ = err.print();
            }
        }
    }
}

fn main() {
    let cli = Cli::parse();

    let command = match (cli.command, cli.input) {
        (Some(cmd), _) => cmd,
        (None, Some(path)) => Commands::Inspect {
            input: path,
            dump_eof: None,
            dump_com: None,
        },
        (None, None) => {
            run_interactive_shell();
            return;
        }
    };

    ui::print_banner();
    if let Err(err) = execute_command(command) {
        ui::print_err(&err);
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_flag_parsing() {
        let root_shortcut = Cli::try_parse_from(["stego_ctf", "-i", "soal.jpg"]).unwrap();
        assert!(root_shortcut.command.is_none());
        assert_eq!(root_shortcut.input.unwrap(), PathBuf::from("soal.jpg"));

        let inspect_cmd = Cli::try_parse_from(["stego_ctf", "inspect", "-i", "soal.jpg"]).unwrap();
        assert!(matches!(inspect_cmd.command, Some(Commands::Inspect { .. })));

        let hide_cmd = Cli::try_parse_from([
            "stego_ctf",
            "hide",
            "-i",
            "in.png",
            "-o",
            "out.png",
            "-m",
            "CTF{ok}",
        ])
        .unwrap();
        assert!(matches!(hide_cmd.command, Some(Commands::Hide { .. })));

        let extract_cmd =
            Cli::try_parse_from(["stego_ctf", "extract", "-i", "out.png", "--raw"]).unwrap();
        assert!(matches!(extract_cmd.command, Some(Commands::Extract { .. })));
    }

    #[test]
    fn test_split_shell_args() {
        let args = split_shell_args(r#"inspect -i "image (1).jpg" --dump-com kunci.pem"#).unwrap();
        assert_eq!(
            args,
            vec!["inspect", "-i", "image (1).jpg", "--dump-com", "kunci.pem"]
        );

        let hide_args = split_shell_args("hide -i in.png -o out.png -m 'CTF{halo dunia}'").unwrap();
        assert_eq!(
            hide_args,
            vec!["hide", "-i", "in.png", "-o", "out.png", "-m", "CTF{halo dunia}"]
        );

        assert!(split_shell_args("inspect -i \"unclosed").is_err());
    }
}
