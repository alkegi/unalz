use std::io::Cursor;
use std::sync::atomic::{AtomicU32, Ordering};

use unalz::archive::{AlzArchive, CompressionMethod};
use unalz::decompress::{bzip2, deflate, raw};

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
    let dir = std::env::temp_dir().join(format!("unalz-test-{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn open_test_archive() -> (AlzArchive, std::path::PathBuf) {
    let dir = test_dir();
    let path = dir.join("test.alz");
    std::fs::write(&path, T_ALZ).unwrap();
    let archive = AlzArchive::open(path.to_str().unwrap()).unwrap();
    (archive, dir)
}

#[test]
fn parse_archive() {
    let (archive, _dir) = open_test_archive();

    assert_eq!(archive.entries.len(), 1);
    let entry = &archive.entries[0];
    assert_eq!(entry.file_name, "t/t.txt");
    assert_eq!(entry.uncompressed_size, 2);
    assert_eq!(entry.compressed_size, 4);
    assert_eq!(entry.compression_method, CompressionMethod::Deflate);
    assert!(!entry.is_encrypted());
    assert!(!entry.is_directory());
}

#[test]
fn extract_to_dir() {
    let (mut archive, dir) = open_test_archive();
    let out = dir.join("out");
    std::fs::create_dir_all(&out).unwrap();

    unalz::extract::extract_all(&mut archive, &out, None, false, true).unwrap();
    assert_eq!(std::fs::read(out.join("t/t.txt")).unwrap(), b"42");
}

#[test]
fn extract_selective() {
    let (mut archive, dir) = open_test_archive();
    let out = dir.join("out");
    std::fs::create_dir_all(&out).unwrap();

    let files = vec!["t/t.txt".to_string()];
    unalz::extract::extract_files(&mut archive, &out, &files, None, false, true).unwrap();
    assert_eq!(std::fs::read(out.join("t/t.txt")).unwrap(), b"42");
}

#[test]
fn extract_nonexistent_file_skipped() {
    let (mut archive, dir) = open_test_archive();
    let out = dir.join("out");
    std::fs::create_dir_all(&out).unwrap();

    let files = vec!["nonexistent.txt".to_string()];
    unalz::extract::extract_files(&mut archive, &out, &files, None, false, true).unwrap();
    assert!(!out.join("nonexistent.txt").exists());
}

#[test]
fn reject_non_alz() {
    let dir = test_dir();
    let path = dir.join("bad.alz");
    std::fs::write(&path, b"not an alz file").unwrap();
    assert!(AlzArchive::open(path.to_str().unwrap()).is_err());
}

#[test]
fn reject_path_traversal() {
    let (mut archive, dir) = open_test_archive();
    archive.entries[0].file_name = "../etc/passwd".to_string();

    let out = dir.join("out");
    std::fs::create_dir_all(&out).unwrap();
    assert!(unalz::extract::extract_all(&mut archive, &out, None, false, true).is_err());
}

/// A DEFLATE entry that expands far beyond its declared uncompressed_size must
/// be rejected (decompression-bomb guard), and no partial file left behind.
#[test]
fn reject_decompression_bomb() {
    use flate2::Compression;
    use flate2::write::DeflateEncoder;
    use std::io::Write;

    // ~2 MB of zeros -> tiny DEFLATE stream.
    let zeros = vec![0u8; 2 * 1024 * 1024];
    let mut comp = Vec::new();
    let mut enc = DeflateEncoder::new(&mut comp, Compression::best());
    enc.write_all(&zeros).unwrap();
    enc.finish().unwrap();

    // Build a minimal ALZ: header + one deflate local file header that LIES,
    // declaring uncompressed_size = 16 while the stream expands to 2 MB.
    let mut a: Vec<u8> = vec![0x41, 0x4c, 0x5a, 0x01, 0x0a, 0x00, 0x00, 0x00]; // "ALZ\x01" + ver/id
    a.extend_from_slice(&[0x42, 0x4c, 0x5a, 0x01]); // "BLZ\x01"
    a.extend_from_slice(&(b"bomb.bin".len() as u16).to_le_bytes());
    a.push(0x20); // attr (archive)
    a.extend_from_slice(&0u32.to_le_bytes()); // time
    a.push(0x80); // descriptor: byte_len = 8
    a.push(0x00); // unknown2
    a.push(0x02); // compression method = deflate
    a.push(0x00); // unknown
    a.extend_from_slice(&0u32.to_le_bytes()); // crc (irrelevant; cap trips first)
    a.extend_from_slice(&(comp.len() as u64).to_le_bytes()); // compressed size
    a.extend_from_slice(&16u64.to_le_bytes()); // uncompressed size (LIE)
    a.extend_from_slice(b"bomb.bin");
    a.extend_from_slice(&comp);
    a.extend_from_slice(&[0x43, 0x4c, 0x5a, 0x02]); // "CLZ\x02" end-of-central-dir
    a.extend_from_slice(&[0u8; 16]); // tail

    let mut archive = AlzArchive::from_bytes(a).unwrap();
    let dir = test_dir();
    let result = unalz::extract::extract_all(&mut archive, &dir, None, false, true);
    assert!(result.is_err(), "bomb should be rejected");
    assert!(
        !dir.join("bomb.bin").exists(),
        "partial bomb output must be cleaned up"
    );
}

#[test]
fn raw_decompress() {
    let data = b"hello world";
    let mut reader = Cursor::new(data.as_slice());
    let mut output = Vec::new();

    let crc =
        raw::extract_raw(&mut reader, &mut output, data.len() as u64, u64::MAX, None).unwrap();

    assert_eq!(&output, data);
    let mut h = crc32fast::Hasher::new();
    h.update(data);
    assert_eq!(crc, h.finalize());
}

#[test]
fn deflate_decompress() {
    use flate2::Compression;
    use flate2::write::DeflateEncoder;
    use std::io::Write;

    let input = b"hello";
    let mut compressed = Vec::new();
    let mut enc = DeflateEncoder::new(&mut compressed, Compression::default());
    enc.write_all(input).unwrap();
    enc.finish().unwrap();

    let mut reader = Cursor::new(compressed.as_slice());
    let mut output = Vec::new();
    let crc = deflate::extract_deflate(
        &mut reader,
        &mut output,
        compressed.len() as u64,
        u64::MAX,
        None,
    )
    .unwrap();

    assert_eq!(&output, input);
    let mut h = crc32fast::Hasher::new();
    h.update(input);
    assert_eq!(crc, h.finalize());
}

#[test]
fn bzip2_decompress() {
    // ALZ-format bzip2 data for "hello world" (generated from standard bzip2
    // by stripping stream header, replacing block/EOS magic with DLZ\x01/\x02,
    // removing per-block CRC and randomised bit).
    let alz_bz2: &[u8] = &[
        0x44, 0x4c, 0x5a, 0x01, 0x00, 0x00, 0x03, 0x23, 0x00, 0x80, 0x00, 0x0c, 0x89, 0x21, 0x00,
        0x40, 0x00, 0x44, 0x06, 0x69, 0x08, 0x60, 0x43, 0x6d, 0x02, 0xa8, 0x4f, 0x44, 0x4c, 0x5a,
        0x02,
    ];

    let mut reader = Cursor::new(alz_bz2);
    let mut output = Vec::new();
    let crc = bzip2::extract_bzip2(
        &mut reader,
        &mut output,
        alz_bz2.len() as u64,
        u64::MAX,
        None,
    )
    .unwrap();

    assert_eq!(&output, b"hello world");
    let mut h = crc32fast::Hasher::new();
    h.update(b"hello world");
    assert_eq!(crc, h.finalize());
}

#[test]
fn trailing_dummy_data_tolerated() {
    let dir = test_dir();
    let path = dir.join("trail.alz");
    let mut data = T_ALZ.to_vec();
    data.extend_from_slice(&[0xa5; 1024]);
    std::fs::write(&path, &data).unwrap();

    let mut archive = AlzArchive::open(path.to_str().unwrap()).unwrap();
    assert_eq!(archive.entries.len(), 1);
    let out = dir.join("out");
    std::fs::create_dir_all(&out).unwrap();
    unalz::extract::extract_all(&mut archive, &out, None, false, true).unwrap();
    assert_eq!(std::fs::read(out.join("t/t.txt")).unwrap(), b"42");
}

/// A truncated archive (e.g. a split set missing its later volumes) must still
/// extract every complete file and report partial success, not discard the run.
#[test]
fn truncated_archive_keeps_complete_files_and_warns() {
    // Two entries built from T_ALZ; the second entry's data is cut short. The
    // parser reads both local headers, then extraction completes entry 1 and
    // hits EOF on entry 2.
    let clz = T_ALZ
        .windows(4)
        .position(|w| w == [0x43, 0x4c, 0x5a, 0x01])
        .unwrap();
    let entry = &T_ALZ[8..clz]; // full first entry: BLZ signature .. end of data

    let mut entry2 = entry.to_vec();
    entry2[25] = b'u'; // rename "t/t.txt" -> "t/u.txt" so it doesn't collide
    entry2.truncate(entry2.len() - 2); // drop 2 of the 4 compressed bytes

    let mut data = Vec::new();
    data.extend_from_slice(&T_ALZ[0..8]); // ALZ header
    data.extend_from_slice(entry);
    data.extend_from_slice(&entry2); // no central directory -> parser stops at EOF

    let dir = test_dir();
    let path = dir.join("trunc.alz");
    std::fs::write(&path, &data).unwrap();

    let mut archive = AlzArchive::open(path.to_str().unwrap()).unwrap();
    assert_eq!(archive.entries.len(), 2);
    let out = dir.join("out");
    std::fs::create_dir_all(&out).unwrap();

    // Partial success: entry 1 kept, entry 2 truncated.
    let complete = unalz::extract::extract_all(&mut archive, &out, None, false, true).unwrap();
    assert!(
        !complete,
        "truncated archive should report partial extraction"
    );
    assert_eq!(std::fs::read(out.join("t/t.txt")).unwrap(), b"42");
}

fn build_single_store_alz(name: &[u8], attr: u8, payload: &[u8]) -> Vec<u8> {
    let crc = crc32fast::hash(payload);
    let mut a: Vec<u8> = vec![0x41, 0x4c, 0x5a, 0x01, 0x0a, 0x00, 0x00, 0x00];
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
    a.extend_from_slice(&[0x43, 0x4c, 0x5a, 0x01]);
    a.extend_from_slice(&[0u8; 12]);
    a.extend_from_slice(&[0x43, 0x4c, 0x5a, 0x02]);
    a.extend_from_slice(&[0u8; 16]);
    a
}

#[test]
fn reject_dot_and_trailing_slash_non_dir_paths() {
    for bad in [".", "./.", "a/."] {
        let (mut archive, dir) = open_test_archive();
        archive.entries[0].file_name = bad.to_string();
        let out = dir.join("out");
        std::fs::create_dir_all(&out).unwrap();
        assert!(
            unalz::extract::extract_all(&mut archive, &out, None, false, true).is_err(),
            "should reject {bad:?}"
        );
    }

    // Non-directory entry ending with '/' must be rejected.
    let (mut archive, dir) = open_test_archive();
    archive.entries[0].file_name = "dir/".to_string();
    let out = dir.join("out");
    std::fs::create_dir_all(&out).unwrap();
    assert!(unalz::extract::extract_all(&mut archive, &out, None, false, true).is_err());

    // Directory entry ending with '/' is allowed and creates the directory.
    let mut dir_archive =
        AlzArchive::from_bytes(build_single_store_alz(b"dir/", 0x10, b"")).unwrap();
    let out_dir = dir.join("out_dir");
    unalz::extract::extract_all(&mut dir_archive, &out_dir, None, false, true).unwrap();
    assert!(out_dir.join("dir").is_dir());
}

#[test]
fn control_chars_sanitized_on_decode_and_extract() {
    let raw_name = b"ev\x00il\x1b[2J\n.txt";
    let mut archive =
        AlzArchive::from_bytes(build_single_store_alz(raw_name, 0x20, b"ok")).unwrap();
    assert_eq!(archive.entries[0].file_name, "evil[2J.txt");

    let dir = test_dir();
    let out = dir.join("out");
    unalz::extract::extract_all(&mut archive, &out, None, false, true).unwrap();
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
    assert!(unalz::extract::extract_all(&mut archive, &out1, None, false, true).is_err());
    assert_eq!(std::fs::read(&victim).unwrap(), b"original");

    // 2. Pre-existing dangling symlink at target file path.
    let out2 = dir.join("out2");
    std::fs::create_dir_all(out2.join("t")).unwrap();
    let dangling_target = outside.join("never_created.txt");
    symlink(&dangling_target, out2.join("t/t.txt")).unwrap();

    let mut archive = AlzArchive::from_bytes(T_ALZ.to_vec()).unwrap();
    assert!(unalz::extract::extract_all(&mut archive, &out2, None, false, true).is_err());
    assert!(!dangling_target.exists());

    // 3. Pre-existing symlink directory along parent path must not allow creating subdirs outside.
    let out3 = dir.join("out3");
    std::fs::create_dir_all(&out3).unwrap();
    symlink(&outside, out3.join("sub")).unwrap();

    let mut archive =
        AlzArchive::from_bytes(build_single_store_alz(b"sub/nested/evil.txt", 0x20, b"x")).unwrap();
    assert!(unalz::extract::extract_all(&mut archive, &out3, None, false, true).is_err());
    assert!(!outside.join("nested").exists());

    // 4. Pre-existing symlink at directory entry path must be refused.
    let out4 = dir.join("out4");
    std::fs::create_dir_all(&out4).unwrap();
    symlink(&outside, out4.join("adir")).unwrap();
    let mut archive = AlzArchive::from_bytes(build_single_store_alz(b"adir", 0x10, b"")).unwrap();
    assert!(unalz::extract::extract_all(&mut archive, &out4, None, false, true).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn deflate_rejects_missing_stream_end_and_keeps_unexpected_eof() {
    use flate2::Compression;
    use flate2::write::DeflateEncoder;
    use std::io::Write;
    use unalz::error::AlzError;

    let input = b"hello world hello world hello world";
    let mut compressed = Vec::new();
    let mut enc = DeflateEncoder::new(&mut compressed, Compression::default());
    enc.write_all(input).unwrap();
    enc.finish().unwrap();

    // Truncated stream with compressed_size matching the truncated buffer:
    // reader does not hit EOF, but DEFLATE never sees Status::StreamEnd.
    let truncated = &compressed[..compressed.len() - 1];
    let mut reader = Cursor::new(truncated);
    let mut out = Vec::new();
    let err = deflate::extract_deflate(
        &mut reader,
        &mut out,
        truncated.len() as u64,
        u64::MAX,
        None,
    )
    .unwrap_err();
    assert!(
        matches!(err, AlzError::InflateFailed(_)),
        "expected InflateFailed, got {err:?}"
    );

    // Reader shorter than declared compressed_size must still surface UnexpectedEof
    // so truncated-archive recovery continues to work.
    let mut short_reader = Cursor::new(truncated);
    let mut out2 = Vec::new();
    let err2 = deflate::extract_deflate(
        &mut short_reader,
        &mut out2,
        compressed.len() as u64,
        u64::MAX,
        None,
    )
    .unwrap_err();
    assert!(
        matches!(err2, AlzError::Io(ref io) if io.kind() == std::io::ErrorKind::UnexpectedEof),
        "expected UnexpectedEof, got {err2:?}"
    );
}

#[test]
fn bzip2_respects_compressed_size_bound_and_limit() {
    use std::io::Read;
    use unalz::error::AlzError;

    let alz_bz2: &[u8] = &[
        0x44, 0x4c, 0x5a, 0x01, 0x00, 0x00, 0x03, 0x23, 0x00, 0x80, 0x00, 0x0c, 0x89, 0x21, 0x00,
        0x40, 0x00, 0x44, 0x06, 0x69, 0x08, 0x60, 0x43, 0x6d, 0x02, 0xa8, 0x4f, 0x44, 0x4c, 0x5a,
        0x02,
    ];
    let mut combined = alz_bz2.to_vec();
    combined.extend_from_slice(b"TRAILING_ADJACENT_BYTES");

    let mut reader = Cursor::new(combined.as_slice());
    let mut output = Vec::new();
    bzip2::extract_bzip2(
        &mut reader,
        &mut output,
        alz_bz2.len() as u64,
        u64::MAX,
        None,
    )
    .unwrap();
    assert_eq!(&output, b"hello world");

    let mut rest = Vec::new();
    reader.read_to_end(&mut rest).unwrap();
    assert_eq!(&rest, b"TRAILING_ADJACENT_BYTES");

    // Declared compressed_size > MAX_BZ2_COMPRESSED (256 MiB) must fail up front.
    let mut empty = Cursor::new(b"" as &[u8]);
    let mut out_err = Vec::new();
    let err = bzip2::extract_bzip2(
        &mut empty,
        &mut out_err,
        256 * 1024 * 1024 + 1,
        u64::MAX,
        None,
    )
    .unwrap_err();
    assert!(matches!(err, AlzError::Bzip2Failed(_)));
}

#[test]
fn cli_exit_codes_match_contract() {
    use std::process::{Command, Stdio};

    let bin = env!("CARGO_BIN_EXE_unalz");
    let dir = test_dir();

    // 1. Complete archive -> exit 0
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

    // 2. Truncated archive (extract all) -> exit 1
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

    let out1 = dir.join("out1");
    let status = Command::new(bin)
        .args(["-q", "-d"])
        .arg(&out1)
        .arg(&trunc_alz)
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(1));
    assert_eq!(std::fs::read(out1.join("t/t.txt")).unwrap(), b"42");

    // 3. Selective extraction of a truncated entry -> exit 1
    let out1_sel = dir.join("out1_sel");
    let status = Command::new(bin)
        .args(["-q", "-d"])
        .arg(&out1_sel)
        .arg(&trunc_alz)
        .arg("t/u.txt")
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(1));

    // 4. Unmatched requested FILE -> exit 2
    let out2 = dir.join("out2");
    let status = Command::new(bin)
        .args(["-q", "-d"])
        .arg(&out2)
        .arg(&ok_alz)
        .arg("nonexistent.txt")
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(2));

    // 5. Missing archive -> exit 2
    let status = Command::new(bin)
        .arg(dir.join("does_not_exist.alz"))
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(2));

    // 6. Corrupt archive on stdin -> exit 2
    let mut child = Command::new(bin)
        .args(["-q", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    std::io::Write::write_all(child.stdin.as_mut().unwrap(), b"not an alz").unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(2));

    // 7. Encrypted archive on stdin without --password -> exit 2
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
    assert_eq!(child.wait().unwrap().code(), Some(2));

    // 8. Encrypted archive with wrong --password -> exit 2
    let status = Command::new(bin)
        .args(["-q", "-P", "wrong", "-d"])
        .arg(dir.join("out_enc2"))
        .arg(&zip20)
        .stdin(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(2));

    // 9. Encrypted archive with valid --password -> exit 0
    let status = Command::new(bin)
        .args(["-q", "-P", "test1234", "-d"])
        .arg(dir.join("out_enc_ok"))
        .arg(&zip20)
        .stdin(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(0));

    let _ = std::fs::remove_dir_all(&dir);
}
