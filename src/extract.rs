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

/// How disk extraction behaves when a destination file already exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum OverwritePolicy {
    /// Overwrite existing regular files (pre-existing symlinks are always refused).
    #[default]
    Overwrite,
    /// Leave existing regular files untouched and skip extraction of that entry.
    Skip,
    /// Fail with [`AlzError::AlreadyExists`] if the destination file exists.
    Error,
}

/// Options controlling extraction to disk.
#[derive(Debug, Clone, Default)]
pub struct ExtractOptions<'a> {
    /// Optional password for encrypted entries.
    pub password: Option<&'a str>,
    /// Policy when a destination file already exists.
    pub overwrite: OverwritePolicy,
}

impl<'a> ExtractOptions<'a> {
    /// Default extraction options (no password, overwrite existing regular files).
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the decryption password.
    pub fn password(mut self, password: Option<&'a str>) -> Self {
        self.password = password;
        self
    }

    /// Set the overwrite policy for existing destination files.
    pub fn overwrite(mut self, policy: OverwritePolicy) -> Self {
        self.overwrite = policy;
        self
    }
}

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

fn setup_crypto(entry: &AlzFileEntry, password: Option<&str>) -> AlzResult<Option<ZipCrypto>> {
    if !entry.is_encrypted() {
        return Ok(None);
    }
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
    Ok(Some(c))
}

/// Extract entry `index` directly into `writer`, verifying exact uncompressed
/// size and CRC-32. Directory entries write nothing and succeed.
pub fn extract_entry_to<W: Write>(
    archive: &mut AlzArchive,
    index: usize,
    writer: &mut W,
    password: Option<&str>,
) -> AlzResult<()> {
    let entry = archive
        .entries
        .get(index)
        .ok_or(AlzError::IndexOutOfBounds {
            index,
            len: archive.entries.len(),
        })?
        .clone();

    if entry.is_directory() {
        return Ok(());
    }

    let mut crypto = setup_crypto(&entry, password)?;
    archive.reader.seek(SeekFrom::Start(entry.data_pos))?;
    let mut limited = (&mut archive.reader).take(entry.compressed_size);

    let mut cw = CountingWriter {
        inner: writer,
        written: 0,
    };
    let crc = decompress_to(
        &mut limited,
        &mut cw,
        &entry,
        entry.uncompressed_size,
        crypto.as_mut(),
    )?;
    if cw.written != entry.uncompressed_size {
        return Err(AlzError::CorruptedFile);
    }
    if crc != entry.file_crc {
        return Err(AlzError::InvalidFileCrc {
            expected: entry.file_crc,
            got: crc,
        });
    }
    Ok(())
}

/// Extract entry `index` safely into `dest_dir`, enforcing path traversal,
/// symlink/`O_NOFOLLOW`, overwrite policy, exact size, and CRC-32 checks.
pub fn extract_entry_to_dir(
    archive: &mut AlzArchive,
    index: usize,
    dest_dir: &Path,
    options: &ExtractOptions<'_>,
) -> AlzResult<()> {
    let entry = archive
        .entries
        .get(index)
        .ok_or(AlzError::IndexOutOfBounds {
            index,
            len: archive.entries.len(),
        })?
        .clone();

    let mut crypto = setup_crypto(&entry, options.password)?;
    let (file_name, rel_path) = sanitize_relative_path(&entry.file_name, entry.is_directory())?;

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

    let dest_path = canonical_dest.join(&rel_path);
    if let Some(parent) = dest_path.parent() {
        let canonical_parent = fs::canonicalize(parent)?;
        if !canonical_parent.starts_with(&canonical_dest) {
            return Err(AlzError::PathTraversal(file_name));
        }
    }

    // Refuse pre-existing symlinks at the target path (even dangling ones) and
    // enforce the requested overwrite policy.
    match fs::symlink_metadata(&dest_path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(AlzError::PathTraversal(file_name));
        }
        Ok(_) => match options.overwrite {
            OverwritePolicy::Overwrite => {}
            OverwritePolicy::Skip => return Ok(()),
            OverwritePolicy::Error => return Err(AlzError::AlreadyExists(dest_path)),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(AlzError::CantOpenDestFile(e)),
    }

    archive.reader.seek(SeekFrom::Start(entry.data_pos))?;
    let mut limited = (&mut archive.reader).take(entry.compressed_size);

    let mut opts = fs::OpenOptions::new();
    match options.overwrite {
        OverwritePolicy::Overwrite => {
            opts.write(true).create(true).truncate(true);
        }
        OverwritePolicy::Skip | OverwritePolicy::Error => {
            opts.write(true).create_new(true);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flag = o_nofollow_flag();
        if flag != 0 {
            opts.custom_flags(flag);
        }
    }
    let mut file = match opts.open(&dest_path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => match options.overwrite {
            OverwritePolicy::Skip => return Ok(()),
            OverwritePolicy::Error => return Err(AlzError::AlreadyExists(dest_path)),
            OverwritePolicy::Overwrite => return Err(AlzError::CantOpenDestFile(e)),
        },
        Err(e) => return Err(AlzError::CantOpenDestFile(e)),
    };

    // On any decompression failure, remove the partial output file so a
    // rejected (e.g. bomb-capped or corrupt) entry leaves nothing behind.
    let mut cw = CountingWriter {
        inner: &mut file,
        written: 0,
    };
    let crc = match decompress_to(
        &mut limited,
        &mut cw,
        &entry,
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

    if crc != entry.file_crc {
        drop(file);
        let _ = fs::remove_file(&dest_path);
        return Err(AlzError::InvalidFileCrc {
            expected: entry.file_crc,
            got: crc,
        });
    }

    file.flush().map_err(AlzError::CantOpenDestFile)?;
    if let Some(systime) = dos_datetime_to_systime(entry.file_time_date) {
        let _ = file.set_modified(systime);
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

/// Whether `entry` matches a requested filter name (exact path, or a directory
/// prefix such as `subdir` / `subdir/` matching `subdir/file.txt`). A filter
/// ending with `/` only matches directory entries or descendants under that
/// directory, never a regular file with the same stem.
pub fn entry_matches_filter(entry: &AlzFileEntry, filter: &str) -> bool {
    let norm_entry = entry.file_name.replace('\\', "/");
    let norm_filter = filter.replace('\\', "/");
    let entry_trimmed = norm_entry.trim_end_matches('/');

    if let Some(dir_prefix) = norm_filter.strip_suffix('/') {
        let dir_prefix = dir_prefix.trim_end_matches('/');
        if dir_prefix.is_empty() {
            return false;
        }
        (entry.is_directory() && entry_trimmed == dir_prefix)
            || norm_entry
                .strip_prefix(dir_prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    } else {
        entry_trimmed == norm_filter
            || norm_entry
                .strip_prefix(norm_filter.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

/// Return entry indices matching any of `files`. Fails with
/// [`AlzError::FileNotFound`] if any requested name matches no entry.
pub fn resolve_filter_indices(archive: &AlzArchive, files: &[String]) -> AlzResult<Vec<usize>> {
    for name in files {
        if !archive
            .entries
            .iter()
            .any(|e| entry_matches_filter(e, name))
        {
            return Err(AlzError::FileNotFound(name.clone()));
        }
    }
    let indices = archive
        .entries
        .iter()
        .enumerate()
        .filter(|(_, e)| files.iter().any(|f| entry_matches_filter(e, f)))
        .map(|(i, _)| i)
        .collect();
    Ok(indices)
}

/// Extract all entries safely into `dest_dir`.
///
/// Returns `Ok(true)` when every entry was extracted completely, or `Ok(false)`
/// when the archive was truncated (complete entries before the cut are kept).
pub fn extract_all(
    archive: &mut AlzArchive,
    dest_dir: &Path,
    options: &ExtractOptions<'_>,
) -> AlzResult<bool> {
    for i in 0..archive.entries.len() {
        match extract_entry_to_dir(archive, i, dest_dir, options) {
            Ok(()) => {}
            Err(ref e) if e.is_truncation() => return Ok(false),
            Err(e) => return Err(e),
        }
    }
    Ok(!archive.truncated)
}

/// Extract entries matching `file_names` safely into `dest_dir`.
///
/// Validates that every requested name matches at least one entry before
/// extracting (`Err(AlzError::FileNotFound)` if unmatched). Extracts all
/// matching entries (including duplicates and directory prefixes).
/// Returns `Ok(true)` if complete, or `Ok(false)` if a matched entry was
/// truncated.
pub fn extract_files(
    archive: &mut AlzArchive,
    dest_dir: &Path,
    file_names: &[String],
    options: &ExtractOptions<'_>,
) -> AlzResult<bool> {
    let indices = resolve_filter_indices(archive, file_names)?;
    for i in indices {
        match extract_entry_to_dir(archive, i, dest_dir, options) {
            Ok(()) => {}
            Err(ref e) if e.is_truncation() => return Ok(false),
            Err(e) => return Err(e),
        }
    }
    Ok(true)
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

    #[test]
    fn filter_handles_exact_dir_prefix_and_trailing_slash() {
        let make = |name: &str, is_dir: bool| AlzFileEntry {
            file_name: name.to_string(),
            file_attribute: if is_dir {
                crate::archive::ATTR_DIRECTORY
            } else {
                crate::archive::ATTR_ARCHIVE
            },
            file_time_date: 0,
            file_descriptor: 0,
            compression_method: CompressionMethod::Store,
            file_crc: 0,
            compressed_size: 0,
            uncompressed_size: 0,
            data_pos: 0,
            enc_check: None,
        };

        let file = make("text.txt", false);
        let nested = make("subdir/a.txt", false);
        let dir = make("subdir/", true);

        assert!(entry_matches_filter(&file, "text.txt"));
        assert!(!entry_matches_filter(&file, "text.txt/"));
        assert!(entry_matches_filter(&nested, "subdir"));
        assert!(entry_matches_filter(&nested, "subdir/"));
        assert!(entry_matches_filter(&dir, "subdir"));
        assert!(entry_matches_filter(&dir, "subdir/"));
        assert!(!entry_matches_filter(
            &make("subdir2/a.txt", false),
            "subdir"
        ));
    }
}
