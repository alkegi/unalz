//! `unalz`: command-line ALZ archive extractor.

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process;

use unalz::archive::{
    ATTR_ARCHIVE, ATTR_DIRECTORY, ATTR_HIDDEN, ATTR_READONLY, ATTR_SYSTEM, AlzArchive,
    archive_totals,
};
use unalz::extract::{self, ExtractOptions, OverwritePolicy};

const USAGE: &str = "\
Usage: unalz [OPTION]... ARCHIVE [FILE]...
  or:  unalz [OPTION]... - [FILE]...

Extract files from an ALZ archive, list its contents, or test integrity.
With no FILE operand every file is processed; otherwise only the named
FILEs are. A single '-' in place of ARCHIVE reads from standard input.

  -l, --list            list the archive contents, do not extract
  -t, --test            test archive integrity, do not write files
  -d, --output-dir=DIR  extract into DIR instead of the current directory
  -p, --pipe            write extracted files to standard output
  -P, --password=PW     decrypt the archive with password PW
  -f, --force           overwrite existing files (default)
  -n, --no-clobber      do not overwrite existing files
  -q, --quiet           suppress informational messages
  -h, --help            display this help and exit
  -V, --version         display version information and exit

Report bugs at <https://github.com/alkegi/unalz/issues>.";

struct Cli {
    list: bool,
    test: bool,
    pipe: bool,
    quiet: bool,
    overwrite: OverwritePolicy,
    dest_dir: Option<PathBuf>,
    password: Option<String>,
    archive: OsString,
    files: Vec<String>,
}

fn version() -> ! {
    println!("unalz {}", env!("CARGO_PKG_VERSION"));
    process::exit(0);
}

fn os_to_string(v: OsString, what: &str) -> Result<String, String> {
    v.into_string()
        .map_err(|_| format!("{what} must be valid UTF-8"))
}

fn parse_args_from<I>(iter: I) -> Result<Cli, String>
where
    I: IntoIterator<Item = OsString>,
{
    let mut list = false;
    let mut test = false;
    let mut pipe = false;
    let mut quiet = false;
    let mut overwrite = OverwritePolicy::Overwrite;
    let mut dest_dir: Option<PathBuf> = None;
    let mut password: Option<String> = None;
    let mut positional: Vec<OsString> = Vec::new();
    let mut options_done = false;

    let mut args = iter.into_iter();
    while let Some(arg_os) = args.next() {
        if options_done {
            positional.push(arg_os);
            continue;
        }
        let Some(arg) = arg_os.to_str() else {
            // Non-UTF-8 OS path: treat as positional (never starts with an
            // option flag that we need to decode as UTF-8, unless it starts
            // with `-d` / `--output-dir=` handled below).
            #[cfg(unix)]
            {
                use std::os::unix::ffi::{OsStrExt, OsStringExt};
                let bytes = arg_os.as_bytes();
                if let Some(rest) = bytes.strip_prefix(b"--output-dir=") {
                    dest_dir = Some(PathBuf::from(OsString::from_vec(rest.to_vec())));
                    continue;
                }
                if let Some(rest) = bytes.strip_prefix(b"-d")
                    && !rest.is_empty()
                {
                    dest_dir = Some(PathBuf::from(OsString::from_vec(rest.to_vec())));
                    continue;
                }
            }
            positional.push(arg_os);
            continue;
        };

        if arg == "-" || !arg.starts_with('-') {
            positional.push(arg_os);
        } else if arg == "--" {
            options_done = true;
        } else if let Some(long) = arg.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((n, v)) => (n, Some(OsString::from(v))),
                None => (long, None),
            };
            let mut next_os = |what: &str| {
                inline.clone().map_or_else(
                    || args.next().ok_or(format!("--{name} requires {what}")),
                    Ok,
                )
            };
            match name {
                "list" => list = true,
                "test" => test = true,
                "pipe" => pipe = true,
                "force" => overwrite = OverwritePolicy::Overwrite,
                "no-clobber" => overwrite = OverwritePolicy::Skip,
                "quiet" => quiet = true,
                "output-dir" => dest_dir = Some(PathBuf::from(next_os("a directory")?)),
                "password" => {
                    let val = next_os("a password")?;
                    password = Some(os_to_string(val, "password")?);
                }
                "help" => {
                    println!("{USAGE}");
                    process::exit(0);
                }
                "version" => version(),
                _ => return Err(format!("unknown option: --{name}")),
            }
        } else {
            // Short-option cluster: -lq, -dDIR, -d DIR, -P PW, ...
            let chars: Vec<char> = arg[1..].chars().collect();
            let mut i = 0;
            while i < chars.len() {
                match chars[i] {
                    'l' => list = true,
                    't' => test = true,
                    'p' => pipe = true,
                    'f' => overwrite = OverwritePolicy::Overwrite,
                    'n' => overwrite = OverwritePolicy::Skip,
                    'q' => quiet = true,
                    'h' => {
                        println!("{USAGE}");
                        process::exit(0);
                    }
                    'V' => version(),
                    opt @ ('d' | 'P') => {
                        let rest: String = chars[i + 1..].iter().collect();
                        if opt == 'd' {
                            let val = if rest.is_empty() {
                                args.next().ok_or(format!("-{opt} requires an argument"))?
                            } else {
                                OsString::from(rest)
                            };
                            dest_dir = Some(PathBuf::from(val));
                        } else {
                            let val = if rest.is_empty() {
                                let raw =
                                    args.next().ok_or(format!("-{opt} requires an argument"))?;
                                os_to_string(raw, "password")?
                            } else {
                                rest
                            };
                            password = Some(val);
                        }
                        break;
                    }
                    c => return Err(format!("unknown option: -{c}")),
                }
                i += 1;
            }
        }
    }

    if positional.is_empty() {
        return Err("no archive specified".into());
    }
    let archive = positional.remove(0);
    let mut files = Vec::with_capacity(positional.len());
    for f in positional {
        files.push(os_to_string(f, "file operand")?);
    }
    Ok(Cli {
        list,
        test,
        pipe,
        quiet,
        overwrite,
        dest_dir,
        password,
        archive,
        files,
    })
}

fn main() {
    let cli = match parse_args_from(std::env::args_os().skip(1)) {
        Ok(cli) => cli,
        Err(e) => {
            eprintln!("unalz: {e}\n\n{USAGE}");
            process::exit(2);
        }
    };

    let quiet = cli.quiet || cli.pipe;
    let is_stdin = cli.archive == "-";
    let display_archive = if is_stdin {
        "stdin".to_string()
    } else {
        Path::new(&cli.archive).display().to_string()
    };

    let mut archive = if is_stdin {
        let mut data = Vec::new();
        if let Err(e) = std::io::stdin().read_to_end(&mut data) {
            eprintln!("unalz: {e}");
            process::exit(1);
        }
        match AlzArchive::from_bytes(data) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("unalz: stdin: {e}");
                process::exit(1);
            }
        }
    } else {
        match AlzArchive::open(&cli.archive) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("unalz: {display_archive}: {e}");
                process::exit(1);
            }
        }
    };

    if cli.list {
        if archive.is_truncated() && !quiet {
            eprintln!("unalz: warning: archive is truncated (missing split volume?)");
        }
        // A closed pipe (`unalz -l big.alz | head`) is the reader's normal way
        // of saying "enough", not a failure.
        if let Err(e) = list_archive(&archive, &display_archive)
            && e.kind() != io::ErrorKind::BrokenPipe
        {
            eprintln!("unalz: {e}");
            process::exit(1);
        }
        return;
    }

    let password = if archive.is_encrypted() {
        if let Some(ref pwd) = cli.password {
            Some(pwd.clone())
        } else if is_stdin {
            eprintln!("unalz: encrypted archive from stdin requires --password");
            process::exit(1);
        } else {
            match prompt_password(&archive) {
                Ok(pwd) => Some(pwd),
                Err(msg) => {
                    eprintln!("unalz: {msg}");
                    process::exit(1);
                }
            }
        }
    } else {
        cli.password.clone()
    };

    let indices: Vec<usize> = if cli.files.is_empty() {
        (0..archive.len()).collect()
    } else {
        match extract::resolve_filter_indices(&archive, &cli.files) {
            Ok(ids) => ids,
            Err(e) => {
                eprintln!("unalz: {e}");
                process::exit(1);
            }
        }
    };

    let total = indices.len();
    let mut truncated = false;

    if cli.test {
        for (done, &idx) in indices.iter().enumerate() {
            let name = archive.entries()[idx].file_name.clone();
            match archive.test_entry(idx, password.as_deref()) {
                Ok(()) => {
                    if !quiet {
                        eprintln!("testing : {name} .. ok");
                    }
                }
                Err(ref e) if e.is_truncation() => {
                    if !quiet {
                        eprintln!(
                            "unalz: warning: archive truncated after {done} of {total} files \
                             (missing split volume?)"
                        );
                    }
                    truncated = true;
                    break;
                }
                Err(e) => {
                    eprintln!("unalz: test failed ({name}): {e}");
                    process::exit(1);
                }
            }
        }
        if archive.is_truncated() && !truncated {
            if !quiet {
                eprintln!("unalz: warning: archive is truncated (missing split volume?)");
            }
            truncated = true;
        }
        if truncated {
            process::exit(3);
        }
        if !quiet {
            eprintln!("tested {total} entries ok.");
        }
        return;
    }

    if cli.pipe {
        let stdout = io::stdout();
        let mut out = stdout.lock();
        for &idx in &indices {
            match archive.extract_to(idx, &mut out, password.as_deref()) {
                Ok(()) => {}
                Err(ref e) if e.is_broken_pipe() => return,
                Err(ref e) if e.is_truncation() => {
                    truncated = true;
                    break;
                }
                Err(e) => {
                    eprintln!("unalz: {e}");
                    process::exit(1);
                }
            }
        }
        if archive.is_truncated() && cli.files.is_empty() {
            truncated = true;
        }
        if truncated {
            process::exit(3);
        }
        return;
    }

    let dest_dir = cli.dest_dir.clone().unwrap_or_else(|| PathBuf::from("."));
    let options = ExtractOptions::new()
        .password(password.as_deref())
        .overwrite(cli.overwrite);

    if !quiet {
        eprintln!("Extract {display_archive} to {}", dest_dir.display());
    }

    for (done, &idx) in indices.iter().enumerate() {
        let name = archive.entries()[idx].file_name.clone();
        let size = archive.entries()[idx].uncompressed_size;
        if !quiet {
            eprint!("extracting : {name} ({size} bytes) ");
        }
        match archive.extract_entry_to_dir(idx, &dest_dir, &options) {
            Ok(()) => {
                if !quiet {
                    eprintln!(".. ok");
                }
            }
            Err(ref e) if e.is_truncation() => {
                if !quiet {
                    eprintln!();
                }
                eprintln!(
                    "unalz: warning: archive truncated after {done} of {total} files \
                     (missing split volume?); kept the complete files"
                );
                truncated = true;
                break;
            }
            Err(e) => {
                if !quiet {
                    eprintln!();
                }
                eprintln!("unalz: extract failed: {e}");
                process::exit(1);
            }
        }
    }

    if !truncated && archive.is_truncated() && cli.files.is_empty() {
        eprintln!(
            "unalz: warning: archive truncated (missing split volume?); \
             kept the {total} complete files"
        );
        truncated = true;
    }

    if truncated {
        if !quiet {
            eprintln!("done (with warnings).");
        }
        process::exit(3);
    }

    if !quiet {
        eprintln!("done.");
    }
}

fn prompt_password(archive: &AlzArchive) -> Result<String, String> {
    for attempt in 1..=3 {
        let pwd = rpassword::prompt_password("Enter password: ")
            .map_err(|_| "encrypted archive, password required (use --password)".to_string())?;
        if archive.verify_password(&pwd).map_err(|e| e.to_string())? {
            return Ok(pwd);
        }
        eprintln!(
            "unalz: incorrect password{}",
            if attempt < 3 { ", try again" } else { "" }
        );
    }
    Err("invalid password".to_string())
}

fn list_archive(archive: &AlzArchive, source: &str) -> io::Result<()> {
    let stdout = io::stdout();
    let mut out = stdout.lock();

    writeln!(out, "\nListing archive: {source}")?;
    writeln!(out)?;
    writeln!(
        out,
        "Attr  Uncomp Size    Comp Size Method  Date & Time & File Name"
    )?;
    writeln!(
        out,
        "----- ------------ ------------ ------- ------------------------------------------------"
    )?;

    for entry in archive.entries() {
        let a = entry.file_attribute;
        let attr = format!(
            "{}{}{}{}{}",
            if a & ATTR_ARCHIVE != 0 { "A" } else { "_" },
            if a & ATTR_DIRECTORY != 0 { "D" } else { "_" },
            if a & ATTR_READONLY != 0 { "R" } else { "_" },
            if a & ATTR_HIDDEN != 0 { "H" } else { "_" },
            if a & ATTR_SYSTEM != 0 { "S" } else { "_" },
        );

        let datetime = entry.modified_time_string();
        let encrypted = if entry.is_encrypted() { "*" } else { "" };

        writeln!(
            out,
            "{attr} {:>12} {:>12} {:<7} {datetime}  {}{encrypted}",
            entry.uncompressed_size,
            entry.compressed_size,
            entry.compression_method,
            entry.file_name,
        )?;
    }

    let (total_uncompressed, total_compressed, file_count) = archive_totals(archive.entries());

    writeln!(
        out,
        "----- ------------ ------------ ------- ------------------------------------------------"
    )?;
    let plural = if file_count <= 1 { "" } else { "s" };
    writeln!(
        out,
        "      {total_uncompressed:>12} {total_compressed:>12}         Total {file_count} file{plural}"
    )
}
