use std::io::Cursor;
use std::sync::atomic::{AtomicU32, Ordering};

use unalz::{AlzArchive, AlzError, CompressionMethod, ExtractOptions, OverwritePolicy};

/// Minimal ALZ archive: one file "t/t.txt" containing "42", DEFLATE compressed.
/// From patool test suite (https://github.com/wummel/patool).
const T_ALZ: &[u8] = &[
    0x41, 0x4c, 0x5a, 0x01, 0x0a, 0x00, 0x00, 0x00, 0x42, 0x4c, 0x5a, 0x01, 0x07, 0x00, 0x20, 0xd8,
    0xb2, 0x8e, 0x41, 0x20, 0x00, 0x02, 0x00, 0x88, 0xb0, 0x24, 0x32, 0x04, 0x00, 0x02, 0x00, 0x74,
    0x2f, 0x74, 0x2e, 0x74, 0x78, 0x74, 0x33, 0x31, 0x02, 0x00, 0x43, 0x4c, 0x5a, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x43, 0x4c, 0x5a, 0x02,
];

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// Per-test unique directory to avoid conflicts with parallel test execution.
fn test_dir() -> std::path::PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("unalz-int-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn open_test_archive() -> (AlzArchive, std::path::PathBuf) {
    let dir = test_dir();
    let path = dir.join("test.alz");
    std::fs::write(&path, T_ALZ).unwrap();
    let archive = AlzArchive::open(&path).unwrap();
    (archive, dir)
}

fn build_single_store_alz(name: &[u8], attr: u8, payload: &[u8]) -> Vec<u8> {
    build_multi_store_alz(&[(name, attr, payload)])
}

fn build_multi_store_alz(entries: &[(&[u8], u8, &[u8])]) -> Vec<u8> {
    let mut a: Vec<u8> = vec![0x41, 0x4c, 0x5a, 0x01, 0x0a, 0x00, 0x00, 0x00];
    for &(name, attr, payload) in entries {
        let crc = crc32fast::hash(payload);
        a.extend_from_slice(&[0x42, 0x4c, 0x5a, 0x01]);
        a.extend_from_slice(&(name.len() as u16).to_le_bytes());
        a.push(attr);
        a.extend_from_slice(&0u32.to_le_bytes());
        a.push(0x40); // descriptor: 4-byte sizes, unencrypted
        a.push(0x00);
        a.push(0x00); // Store
        a.push(0x00);
        a.extend_from_slice(&crc.to_le_bytes());
        a.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        a.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        a.extend_from_slice(name);
        a.extend_from_slice(payload);
    }
    a.extend_from_slice(&[0x43, 0x4c, 0x5a, 0x01]);
    a.extend_from_slice(&[0u8; 12]);
    a.extend_from_slice(&[0x43, 0x4c, 0x5a, 0x02]);
    a.extend_from_slice(&[0u8; 16]);
    a
}

#[test]
fn parse_archive_and_streaming_api() {
    let (mut archive, dir) = open_test_archive();

    assert_eq!(archive.len(), 1);
    assert!(!archive.is_empty());
    let entry = &archive.entries()[0];
    assert_eq!(entry.file_name, "t/t.txt");
    assert_eq!(entry.uncompressed_size, 2);
    assert_eq!(entry.compressed_size, 4);
    assert_eq!(entry.compression_method, CompressionMethod::Deflate);
    assert!(!entry.is_encrypted());
    assert!(!entry.is_directory());

    // In-memory read_entry and Write-sink extract_to without borrow conflict.
    assert_eq!(archive.read_entry(0, None).unwrap(), b"42");
    let mut sink = Vec::new();
    archive.extract_to(0, &mut sink, None).unwrap();
    assert_eq!(sink, b"42");
    assert!(archive.test_all(None).unwrap());

    // Out-of-bounds index returns typed error.
    assert!(matches!(
        archive.read_entry(99, None),
        Err(AlzError::IndexOutOfBounds { index: 99, len: 1 })
    ));

    // Generic seekable reader support.
    let mut from_rd = AlzArchive::from_reader(Cursor::new(T_ALZ.to_vec())).unwrap();
    assert_eq!(from_rd.read_entry(0, None).unwrap(), b"42");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn extract_to_dir_and_overwrite_policies() {
    let (mut archive, dir) = open_test_archive();
    let out = dir.join("out");

    archive
        .extract_all(&out, &ExtractOptions::default())
        .unwrap();
    assert_eq!(std::fs::read(out.join("t/t.txt")).unwrap(), b"42");

    // OverwritePolicy::Skip keeps pre-existing file contents.
    std::fs::write(out.join("t/t.txt"), b"custom").unwrap();
    archive
        .extract_all(
            &out,
            &ExtractOptions::new().overwrite(OverwritePolicy::Skip),
        )
        .unwrap();
    assert_eq!(std::fs::read(out.join("t/t.txt")).unwrap(), b"custom");

    // OverwritePolicy::Error fails with AlreadyExists.
    let err = archive
        .extract_all(
            &out,
            &ExtractOptions::new().overwrite(OverwritePolicy::Error),
        )
        .unwrap_err();
    assert!(matches!(err, AlzError::AlreadyExists(_)));
    assert_eq!(std::fs::read(out.join("t/t.txt")).unwrap(), b"custom");

    // OverwritePolicy::Overwrite replaces the existing file.
    archive
        .extract_all(
            &out,
            &ExtractOptions::new().overwrite(OverwritePolicy::Overwrite),
        )
        .unwrap();
    assert_eq!(std::fs::read(out.join("t/t.txt")).unwrap(), b"42");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn extract_selective_and_duplicate_entries() {
    let (mut archive, dir) = open_test_archive();
    let out = dir.join("out");

    let files = vec!["t/t.txt".to_string()];
    archive
        .extract_files(&out, &files, &ExtractOptions::default())
        .unwrap();
    assert_eq!(std::fs::read(out.join("t/t.txt")).unwrap(), b"42");

    // Unmatched file returns FileNotFound without writing anything.
    let err = archive
        .extract_files(
            &out,
            &["nonexistent.txt".to_string()],
            &ExtractOptions::default(),
        )
        .unwrap_err();
    assert!(matches!(err, AlzError::FileNotFound(_)));

    // Duplicate entries in selective extraction all extract in archive order.
    let dup = build_multi_store_alz(&[(b"dup.txt", 0x20, b"first"), (b"dup.txt", 0x20, b"second")]);
    let mut dup_arch = AlzArchive::from_bytes(dup).unwrap();
    let out_dup = dir.join("out_dup");
    dup_arch
        .extract_files(
            &out_dup,
            &["dup.txt".to_string()],
            &ExtractOptions::default(),
        )
        .unwrap();
    assert_eq!(std::fs::read(out_dup.join("dup.txt")).unwrap(), b"second");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reject_non_alz_and_short_garbage() {
    let dir = test_dir();
    for (name, bytes) in [
        ("empty.alz", &b""[..]),
        ("one.alz", b"X"),
        ("three.alz", b"ALZ"),
        ("bad.alz", b"not an alz file"),
    ] {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        let err = AlzArchive::open(&path).err().unwrap();
        assert!(
            matches!(err, AlzError::NotAlzFile),
            "{name}: expected NotAlzFile, got {err:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn error_source_exposes_io_error() {
    use std::error::Error;
    let err = AlzArchive::open("/nonexistent/path/to/archive.alz")
        .err()
        .unwrap();
    assert!(matches!(err, AlzError::CantOpenFile(_)));
    assert!(err.source().is_some());
}

#[test]
fn reject_path_traversal() {
    let (mut archive, dir) = open_test_archive();
    archive.entries[0].file_name = "../etc/passwd".to_string();

    let out = dir.join("out");
    assert!(
        archive
            .extract_all(&out, &ExtractOptions::default())
            .is_err()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reject_decompression_bomb() {
    use flate2::Compression;
    use flate2::write::DeflateEncoder;
    use std::io::Write;

    let zeros = vec![0u8; 2 * 1024 * 1024];
    let mut comp = Vec::new();
    let mut enc = DeflateEncoder::new(&mut comp, Compression::best());
    enc.write_all(&zeros).unwrap();
    enc.finish().unwrap();

    let mut a: Vec<u8> = vec![0x41, 0x4c, 0x5a, 0x01, 0x0a, 0x00, 0x00, 0x00];
    a.extend_from_slice(&[0x42, 0x4c, 0x5a, 0x01]);
    a.extend_from_slice(&(b"bomb.bin".len() as u16).to_le_bytes());
    a.push(0x20);
    a.extend_from_slice(&0u32.to_le_bytes());
    a.push(0x80);
    a.push(0x00);
    a.push(0x02);
    a.push(0x00);
    a.extend_from_slice(&0u32.to_le_bytes());
    a.extend_from_slice(&(comp.len() as u64).to_le_bytes());
    a.extend_from_slice(&16u64.to_le_bytes());
    a.extend_from_slice(b"bomb.bin");
    a.extend_from_slice(&comp);
    a.extend_from_slice(&[0x43, 0x4c, 0x5a, 0x02]);
    a.extend_from_slice(&[0u8; 16]);

    let mut archive = AlzArchive::from_bytes(a).unwrap();
    let dir = test_dir();
    let result = archive.extract_all(&dir, &ExtractOptions::default());
    assert!(result.is_err(), "bomb should be rejected");
    assert!(!dir.join("bomb.bin").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn trailing_dummy_data_tolerated() {
    let dir = test_dir();
    let path = dir.join("trail.alz");
    let mut data = T_ALZ.to_vec();
    data.extend_from_slice(&[0xa5; 1024]);
    std::fs::write(&path, &data).unwrap();

    let mut archive = AlzArchive::open(&path).unwrap();
    assert_eq!(archive.len(), 1);
    let out = dir.join("out");
    archive
        .extract_all(&out, &ExtractOptions::default())
        .unwrap();
    assert_eq!(std::fs::read(out.join("t/t.txt")).unwrap(), b"42");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn truncated_archive_keeps_complete_files_and_warns() {
    let clz = T_ALZ
        .windows(4)
        .position(|w| w == [0x43, 0x4c, 0x5a, 0x01])
        .unwrap();
    let entry = &T_ALZ[8..clz];

    let mut entry2 = entry.to_vec();
    entry2[25] = b'u';
    entry2.truncate(entry2.len() - 2);

    let mut data = Vec::new();
    data.extend_from_slice(&T_ALZ[0..8]);
    data.extend_from_slice(entry);
    data.extend_from_slice(&entry2);

    let dir = test_dir();
    let path = dir.join("trunc.alz");
    std::fs::write(&path, &data).unwrap();

    let mut archive = AlzArchive::open(&path).unwrap();
    assert_eq!(archive.len(), 2);
    let out = dir.join("out");

    let complete = archive
        .extract_all(&out, &ExtractOptions::default())
        .unwrap();
    assert!(
        !complete,
        "truncated archive should report partial extraction"
    );
    assert_eq!(std::fs::read(out.join("t/t.txt")).unwrap(), b"42");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reject_dot_and_trailing_slash_non_dir_paths() {
    for bad in [".", "./.", "a/."] {
        let (mut archive, dir) = open_test_archive();
        archive.entries[0].file_name = bad.to_string();
        let out = dir.join("out");
        assert!(
            archive
                .extract_all(&out, &ExtractOptions::default())
                .is_err(),
            "should reject {bad:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    let (mut archive, dir) = open_test_archive();
    archive.entries[0].file_name = "dir/".to_string();
    let out = dir.join("out");
    assert!(
        archive
            .extract_all(&out, &ExtractOptions::default())
            .is_err()
    );

    let mut dir_archive =
        AlzArchive::from_bytes(build_single_store_alz(b"dir/", 0x10, b"")).unwrap();
    let out_dir = dir.join("out_dir");
    dir_archive
        .extract_all(&out_dir, &ExtractOptions::default())
        .unwrap();
    assert!(out_dir.join("dir").is_dir());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn control_chars_sanitized_on_decode_and_extract() {
    let raw_name = b"ev\x00il\x1b[2J\n.txt";
    let mut archive =
        AlzArchive::from_bytes(build_single_store_alz(raw_name, 0x20, b"ok")).unwrap();
    assert_eq!(archive.entries()[0].file_name, "evil[2J.txt");

    let dir = test_dir();
    let out = dir.join("out");
    archive
        .extract_all(&out, &ExtractOptions::default())
        .unwrap();
    assert_eq!(std::fs::read(out.join("evil[2J.txt")).unwrap(), b"ok");
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn refuse_preexisting_target_and_parent_symlinks() {
    use std::os::unix::fs::symlink;

    let dir = test_dir();
    let outside = dir.join("outside");
    std::fs::create_dir_all(&outside).unwrap();

    // 1. Pre-existing symlink at target file path.
    let out1 = dir.join("out1");
    std::fs::create_dir_all(out1.join("t")).unwrap();
    let victim = outside.join("victim.txt");
    std::fs::write(&victim, b"original").unwrap();
    symlink(&victim, out1.join("t/t.txt")).unwrap();

    let mut archive = AlzArchive::from_bytes(T_ALZ.to_vec()).unwrap();
    assert!(
        archive
            .extract_all(&out1, &ExtractOptions::default())
            .is_err()
    );
    assert_eq!(std::fs::read(&victim).unwrap(), b"original");

    // 2. Pre-existing dangling symlink at target file path.
    let out2 = dir.join("out2");
    std::fs::create_dir_all(out2.join("t")).unwrap();
    let dangling_target = outside.join("never_created.txt");
    symlink(&dangling_target, out2.join("t/t.txt")).unwrap();

    let mut archive = AlzArchive::from_bytes(T_ALZ.to_vec()).unwrap();
    assert!(
        archive
            .extract_all(&out2, &ExtractOptions::default())
            .is_err()
    );
    assert!(!dangling_target.exists());

    // 3. Pre-existing symlink directory along parent path.
    let out3 = dir.join("out3");
    std::fs::create_dir_all(&out3).unwrap();
    symlink(&outside, out3.join("sub")).unwrap();

    let mut archive =
        AlzArchive::from_bytes(build_single_store_alz(b"sub/nested/evil.txt", 0x20, b"x")).unwrap();
    assert!(
        archive
            .extract_all(&out3, &ExtractOptions::default())
            .is_err()
    );
    assert!(!outside.join("nested").exists());

    // 4. Pre-existing symlink at directory entry path.
    let out4 = dir.join("out4");
    std::fs::create_dir_all(&out4).unwrap();
    symlink(&outside, out4.join("adir")).unwrap();
    let mut archive = AlzArchive::from_bytes(build_single_store_alz(b"adir", 0x10, b"")).unwrap();
    assert!(
        archive
            .extract_all(&out4, &ExtractOptions::default())
            .is_err()
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_exit_codes_match_contract() {
    use std::process::{Command, Stdio};

    let bin = env!("CARGO_BIN_EXE_unalz");
    let dir = test_dir();

    // 0: complete archive
    let ok_alz = dir.join("ok.alz");
    std::fs::write(&ok_alz, T_ALZ).unwrap();
    let out0 = dir.join("out0");
    let status = Command::new(bin)
        .args(["-q", "-d"])
        .arg(&out0)
        .arg(&ok_alz)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(0));
    assert_eq!(std::fs::read(out0.join("t/t.txt")).unwrap(), b"42");

    // 3: truncated archive (full & selective)
    let clz = T_ALZ
        .windows(4)
        .position(|w| w == [0x43, 0x4c, 0x5a, 0x01])
        .unwrap();
    let entry = &T_ALZ[8..clz];
    let mut entry2 = entry.to_vec();
    entry2[25] = b'u';
    entry2.truncate(entry2.len() - 2);
    let mut trunc_data = Vec::new();
    trunc_data.extend_from_slice(&T_ALZ[0..8]);
    trunc_data.extend_from_slice(entry);
    trunc_data.extend_from_slice(&entry2);
    let trunc_alz = dir.join("trunc.alz");
    std::fs::write(&trunc_alz, &trunc_data).unwrap();

    let out3 = dir.join("out3");
    let status = Command::new(bin)
        .args(["-q", "-d"])
        .arg(&out3)
        .arg(&trunc_alz)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(3));
    assert_eq!(std::fs::read(out3.join("t/t.txt")).unwrap(), b"42");

    let out3_sel = dir.join("out3_sel");
    let status = Command::new(bin)
        .args(["-q", "-d"])
        .arg(&out3_sel)
        .arg(&trunc_alz)
        .arg("t/u.txt")
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(3));

    // 1: unmatched requested FILE
    let status = Command::new(bin)
        .args(["-q", "-d"])
        .arg(dir.join("out1"))
        .arg(&ok_alz)
        .arg("nonexistent.txt")
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(1));

    // 1: missing archive
    let status = Command::new(bin)
        .arg(dir.join("does_not_exist.alz"))
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(1));

    // 1: empty / short non-ALZ file
    let empty_alz = dir.join("empty.alz");
    std::fs::write(&empty_alz, b"").unwrap();
    let status = Command::new(bin)
        .args(["-q", "-d"])
        .arg(dir.join("out_empty"))
        .arg(&empty_alz)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(1));

    // 1: corrupt archive on stdin
    let mut child = Command::new(bin)
        .args(["-q", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    std::io::Write::write_all(child.stdin.as_mut().unwrap(), b"not an alz").unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(1));

    // 1: encrypted archive on stdin without --password
    let zip20 = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/zip20.alz");
    let enc_bytes = std::fs::read(&zip20).unwrap();
    let mut child = Command::new(bin)
        .args(["-q", "-d"])
        .arg(dir.join("out_enc"))
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    std::io::Write::write_all(child.stdin.as_mut().unwrap(), &enc_bytes).unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(1));

    // 1: encrypted archive with wrong --password
    let status = Command::new(bin)
        .args(["-q", "-P", "wrong", "-d"])
        .arg(dir.join("out_enc2"))
        .arg(&zip20)
        .stdin(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(1));

    // 0: encrypted archive with valid --password
    let status = Command::new(bin)
        .args(["-q", "-P", "test1234", "-d"])
        .arg(dir.join("out_enc_ok"))
        .arg(&zip20)
        .stdin(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(0));

    // 0: --test verifies without writing files
    let status = Command::new(bin)
        .args(["-q", "-t", "-P", "test1234"])
        .arg(&zip20)
        .stdin(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(0));

    // 0: -n (--no-clobber) preserves existing files, -f overwrites
    let out_nc = dir.join("out_nc");
    std::fs::create_dir_all(out_nc.join("t")).unwrap();
    std::fs::write(out_nc.join("t/t.txt"), b"keep").unwrap();
    let status = Command::new(bin)
        .args(["-q", "-n", "-d"])
        .arg(&out_nc)
        .arg(&ok_alz)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(0));
    assert_eq!(std::fs::read(out_nc.join("t/t.txt")).unwrap(), b"keep");

    let status = Command::new(bin)
        .args(["-q", "-f", "-d"])
        .arg(&out_nc)
        .arg(&ok_alz)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(0));
    assert_eq!(std::fs::read(out_nc.join("t/t.txt")).unwrap(), b"42");

    // 2: invalid CLI option
    let status = Command::new(bin)
        .args(["--no-such-flag", "a.alz"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(2));

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn cli_handles_non_utf8_os_paths() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    use std::process::{Command, Stdio};

    let bin = env!("CARGO_BIN_EXE_unalz");
    let dir = test_dir();
    let bad_utf8_arc = dir.join(OsString::from_vec(b"arch_\xff.alz".to_vec()));
    let bad_utf8_out = dir.join(OsString::from_vec(b"out_\xfe".to_vec()));
    std::fs::write(&bad_utf8_arc, T_ALZ).unwrap();

    let status = Command::new(bin)
        .arg("-q")
        .arg("-d")
        .arg(&bad_utf8_out)
        .arg(&bad_utf8_arc)
        .stdin(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(0));
    assert_eq!(std::fs::read(bad_utf8_out.join("t/t.txt")).unwrap(), b"42");

    let _ = std::fs::remove_dir_all(&dir);
}
