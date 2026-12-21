//! Entry extraction: path safety, decompression dispatch, and CRC verification.

use std::fs;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

use crate::archive::{AlzArchive, AlzFileEntry, CompressionMethod};
use crate::crypto::ZipCrypto;
use crate::decompress::{bzip2, deflate, raw};
use crate::dostime::dos_datetime_to_systime;
use crate::encoding::{password_to_cp949, sanitize_control_chars};
use crate::error::{AlzError, AlzResult};

#[cfg(unix)]
const fn o_nofollow_flag() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )
    ))]
    {
        0o100000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        ))
    ))]
    {
        0o400000
    }
    #[cfg(any(target_os = "solaris", target_os = "illumos"))]
    {
        0x20000
    }
    #[cfg(target_os = "haiku")]
    {
        0x80000
    }
    #[cfg(target_os = "aix")]
    {
        0x1000000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux",
        target_os = "android",
        target_os = "solaris",
        target_os = "illumos",
        target_os = "haiku",
        target_os = "aix"
    )))]
    {
        0
    }
}

/// Normalize an entry path, strip control characters, and rebuild a relative
/// path strictly from `Component::Normal` components. Rejects traversal (`..`),
/// absolute roots, Windows prefixes, nameless/dot paths (`.`, `./.`), and
/// non-directory entries ending with `/` or `/.`.
fn sanitize_relative_path(name: &str, is_dir: bool) -> AlzResult<(String, PathBuf)> {
    let normalized = sanitize_control_chars(&name.replace('\\', "/"));

    if !is_dir && (normalized.ends_with('/') || normalized.ends_with("/.")) {
        return Err(AlzError::PathTraversal(normalized));
    }

    let mut rel = PathBuf::new();
    let mut has_normal = false;
    for comp in Path::new(&normalized).components() {
        match comp {
            Component::Normal(c) => {
                rel.push(c);
                has_normal = true;
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(AlzError::PathTraversal(normalized));
            }
        }
    }

    if !has_normal {
        return Err(AlzError::PathTraversal(normalized));
    }

    Ok((normalized, rel))
}

/// Walk `rel_dir` inside `base`, refusing any pre-existing symlink component
/// before creating child directories.
fn ensure_dir_no_symlink(base: &Path, rel_dir: &Path, display_name: &str) -> AlzResult<()> {
    let mut cur = base.to_path_buf();
    for comp in rel_dir.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(AlzError::PathTraversal(display_name.to_string()));
                }
                if !meta.is_dir() {
                    return Err(AlzError::CantOpenDestFile(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!("{} exists and is not a directory", cur.display()),
                    )));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => match fs::create_dir(&cur) {
                Ok(()) => {}
                Err(create_err) if create_err.kind() == io::ErrorKind::AlreadyExists => {
                    let meta = fs::symlink_metadata(&cur).map_err(AlzError::CantOpenDestFile)?;
                    if meta.file_type().is_symlink() {
                        return Err(AlzError::PathTraversal(display_name.to_string()));
                    }
                    if !meta.is_dir() {
                        return Err(AlzError::CantOpenDestFile(create_err));
                    }
                }
                Err(create_err) => return Err(AlzError::CantOpenDestFile(create_err)),
            },
            Err(e) => return Err(AlzError::CantOpenDestFile(e)),
        }
    }
    Ok(())
}

struct CountingWriter<'a, W: Write> {
    inner: &'a mut W,
    written: u64,
}

impl<W: Write> Write for CountingWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Extract a single file entry from the archive.
pub fn extract_entry(
    archive: &mut AlzArchive,
    entry: &AlzFileEntry,
    dest_dir: &Path,
    password: Option<&str>,
    pipe_mode: bool,
) -> AlzResult<()> {
    let mut crypto = if entry.is_encrypted() {
        let pwd = password.ok_or(AlzError::PasswordNotSet)?;
        let enc_chk = entry.enc_check.as_ref().ok_or(AlzError::PasswordNotSet)?;
        // ZIP keys are derived from the CP949 bytes of the password.
        let pwd_bytes = password_to_cp949(pwd);
        let mut c = ZipCrypto::new(&pwd_bytes);
        if !c.check_header(
            enc_chk,
            entry.file_crc,
            entry.file_time_date,
            entry.has_data_descriptor(),
        ) {
            return Err(AlzError::InvalidPassword);
        }
        // The verify step above consumed the cipher's key state, so start over
        // and re-run the 12-byte header to reach the keystream for the payload.
        let mut c = ZipCrypto::new(&pwd_bytes);
        let mut hdr_copy = *enc_chk;
        c.decrypt(&mut hdr_copy);
        Some(c)
    } else {
        None
    };

    let (file_name, rel_path) = sanitize_relative_path(&entry.file_name, entry.is_directory())?;

    let dest_path = if pipe_mode {
        dest_dir.join(&rel_path)
    } else {
        // Create the destination up front so `-d newdir` works and canonicalize
        // (which requires an existing path) has something to resolve.
        fs::create_dir_all(dest_dir)?;
        let canonical_dest = fs::canonicalize(dest_dir)?;

        if entry.is_directory() {
            ensure_dir_no_symlink(&canonical_dest, &rel_path, &file_name)?;
            return Ok(());
        }

        if let Some(parent_rel) = rel_path.parent() {
            ensure_dir_no_symlink(&canonical_dest, parent_rel, &file_name)?;
        }

        let target = canonical_dest.join(&rel_path);
        if let Some(parent) = target.parent() {
            let canonical_parent = fs::canonicalize(parent)?;
            if !canonical_parent.starts_with(&canonical_dest) {
                return Err(AlzError::PathTraversal(file_name));
            }
        }

        // Refuse pre-existing symlinks at the target path (even dangling ones).
        match fs::symlink_metadata(&target) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(AlzError::PathTraversal(file_name));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(AlzError::CantOpenDestFile(e)),
        }

        target
    };

    if entry.is_directory() {
        return Ok(());
    }

    archive.reader.seek(SeekFrom::Start(entry.data_pos))?;
    let mut limited = (&mut archive.reader).take(entry.compressed_size);

    let crc = if pipe_mode {
        let stdout = io::stdout();
        let mut out = stdout.lock();
        let mut cw = CountingWriter {
            inner: &mut out,
            written: 0,
        };
        let crc = decompress_to(
            &mut limited,
            &mut cw,
            entry,
            entry.uncompressed_size,
            crypto.as_mut(),
        )?;
        if cw.written != entry.uncompressed_size {
            return Err(AlzError::CorruptedFile);
        }
        crc
    } else {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let flag = o_nofollow_flag();
            if flag != 0 {
                opts.custom_flags(flag);
            }
        }
        let mut file = opts.open(&dest_path).map_err(AlzError::CantOpenDestFile)?;
        // On any decompression failure, remove the partial output file so a
        // rejected (e.g. bomb-capped or corrupt) entry leaves nothing behind.
        let mut cw = CountingWriter {
            inner: &mut file,
            written: 0,
        };
        let crc = match decompress_to(
            &mut limited,
            &mut cw,
            entry,
            entry.uncompressed_size,
            crypto.as_mut(),
        ) {
            Ok(crc) => {
                if cw.written != entry.uncompressed_size {
                    drop(file);
                    let _ = fs::remove_file(&dest_path);
                    return Err(AlzError::CorruptedFile);
                }
                crc
            }
            Err(e) => {
                drop(file);
                let _ = fs::remove_file(&dest_path);
                return Err(e);
            }
        };
        file.flush().map_err(AlzError::CantOpenDestFile)?;
        if let Some(systime) = dos_datetime_to_systime(entry.file_time_date) {
            let _ = file.set_modified(systime);
        }
        drop(file);

        crc
    };

    if crc != entry.file_crc {
        if !pipe_mode {
            let _ = fs::remove_file(&dest_path);
        }
        return Err(AlzError::InvalidFileCrc {
            expected: entry.file_crc,
            got: crc,
        });
    }

    Ok(())
}

fn decompress_to<R: io::Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    entry: &AlzFileEntry,
    max_output: u64,
    crypto: Option<&mut ZipCrypto>,
) -> AlzResult<u32> {
    match entry.compression_method {
        CompressionMethod::Store => {
            raw::extract_raw(reader, writer, entry.compressed_size, max_output, crypto)
        }
        CompressionMethod::Deflate => {
            deflate::extract_deflate(reader, writer, entry.compressed_size, max_output, crypto)
        }
        CompressionMethod::Bzip2 => {
            bzip2::extract_bzip2(reader, writer, entry.compressed_size, max_output, crypto)
        }
        CompressionMethod::Unknown(n) => Err(AlzError::UnknownCompressionMethod(n)),
    }
}

/// A premature end of data (missing volume or partial download), not a format
/// error; every entry before the cut is intact.
fn is_truncation(e: &AlzError) -> bool {
    matches!(e, AlzError::Io(io) if io.kind() == io::ErrorKind::UnexpectedEof)
}

/// Extract all entries. Returns `Ok(true)` when every entry was written, or
/// `Ok(false)` when the archive was truncated: the complete files before the
/// cut are kept and a warning is printed.
pub fn extract_all(
    archive: &mut AlzArchive,
    dest_dir: &Path,
    password: Option<&str>,
    pipe_mode: bool,
    quiet: bool,
) -> AlzResult<bool> {
    let entries: Vec<AlzFileEntry> = archive.entries.clone();
    let total = entries.len();
    for (done, entry) in entries.iter().enumerate() {
        if !quiet && !pipe_mode {
            eprint!(
                "\nextracting : {} ({}bytes) ",
                sanitize_control_chars(&entry.file_name),
                entry.uncompressed_size
            );
        }
        match extract_entry(archive, entry, dest_dir, password, pipe_mode) {
            Ok(()) => {
                if !quiet && !pipe_mode {
                    eprint!(".. ok");
                }
            }
            Err(ref e) if is_truncation(e) => {
                eprintln!(
                    "\nwarning: archive truncated after {done} of {total} files \
                     (missing split volume?); kept the complete files"
                );
                return Ok(false);
            }
            Err(e) => return Err(e),
        }
    }
    // The index itself may have ended on a truncated header, so there is no cut
    // mid-entry to report above yet the archive is still incomplete.
    if archive.truncated {
        eprintln!(
            "\nwarning: archive truncated (missing split volume?); \
             kept the {total} complete files"
        );
        return Ok(false);
    }
    Ok(true)
}

/// Extract specific files by name.
pub fn extract_files(
    archive: &mut AlzArchive,
    dest_dir: &Path,
    file_names: &[String],
    password: Option<&str>,
    pipe_mode: bool,
    quiet: bool,
) -> AlzResult<bool> {
    let entries: Vec<AlzFileEntry> = archive.entries.clone();
    let mut all_matched = true;
    for name in file_names {
        if let Some(entry) = entries.iter().find(|e| e.file_name == *name) {
            if !quiet && !pipe_mode {
                eprint!(
                    "\nextracting : {} ({}bytes) ",
                    sanitize_control_chars(&entry.file_name),
                    entry.uncompressed_size
                );
            }
            match extract_entry(archive, entry, dest_dir, password, pipe_mode) {
                Ok(()) => {
                    if !quiet && !pipe_mode {
                        eprint!(".. ok");
                    }
                }
                Err(ref e) if is_truncation(e) => {
                    eprintln!(
                        "\nwarning: {name} is truncated (missing split volume?); \
                         its data is incomplete"
                    );
                    return Ok(false);
                }
                Err(e) => return Err(e),
            }
        } else {
            all_matched = false;
            if !quiet && !pipe_mode {
                eprintln!("\nfilename not matched : {}", sanitize_control_chars(name));
            }
        }
    }
    Ok(all_matched)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsafe_components_are_rejected() {
        for p in [
            "../etc",
            "a/../../b",
            "..",
            "a/..",
            "/etc/passwd",
            ".",
            "./.",
            "",
            "\x1b\0\r\n",
            "a/.",
        ] {
            assert!(
                sanitize_relative_path(p, false).is_err(),
                "should reject {p:?}"
            );
        }
        assert!(
            sanitize_relative_path("dir/", false).is_err(),
            "should reject non-dir trailing slash"
        );
        assert!(
            sanitize_relative_path("dir\\", false).is_err(),
            "should reject non-dir trailing backslash"
        );
        assert_eq!(
            sanitize_relative_path("dir/", true).unwrap().1,
            Path::new("dir")
        );
        assert_eq!(
            sanitize_relative_path("./a/./b.txt", false).unwrap().1,
            Path::new("a/b.txt")
        );
        assert_eq!(
            sanitize_relative_path("ev\x00il\x1b[2J.txt", false)
                .unwrap()
                .1,
            Path::new("evil[2J.txt")
        );
        for p in ["a/b/c.txt", "한글.txt", "deep/dir/file", "a.b/c"] {
            assert!(
                sanitize_relative_path(p, false).is_ok(),
                "should allow {p:?}"
            );
        }
    }
}
