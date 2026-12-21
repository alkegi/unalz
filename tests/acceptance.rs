//! Black-box acceptance tests for `unalz` CLI and public extraction API.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use unalz::archive::AlzArchive;

const BIN: &str = env!("CARGO_BIN_EXE_unalz");

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(prefix: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("{prefix}_{}_{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create scratch dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture(name: &str) -> PathBuf {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("data")
        .join(name);
    assert!(p.is_file(), "missing fixture: {}", p.display());
    p
}

fn build_store_alz(name: &[u8], attr: u8, payload: &[u8]) -> Vec<u8> {
    let crc = crc32fast::hash(payload);
    let mut a: Vec<u8> = vec![0x41, 0x4C, 0x5A, 0x01, 0x0A, 0x00, 0x00, 0x00];
    a.extend_from_slice(&[0x42, 0x4C, 0x5A, 0x01]);
    a.extend_from_slice(&(name.len() as u16).to_le_bytes());
    a.push(attr);
    a.extend_from_slice(&0u32.to_le_bytes());
    a.push(0x40); // 4-byte sizes, unencrypted
    a.push(0x00);
    a.push(0x00); // Store
    a.push(0x00);
    a.extend_from_slice(&crc.to_le_bytes());
    a.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    a.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    a.extend_from_slice(name);
    a.extend_from_slice(payload);
    a.extend_from_slice(&[0x43, 0x4C, 0x5A, 0x01]);
    a.extend_from_slice(&[0u8; 12]);
    a.extend_from_slice(&[0x43, 0x4C, 0x5A, 0x02]);
    a.extend_from_slice(&[0u8; 16]);
    a
}

fn build_truncated_two_entry_alz() -> Vec<u8> {
    let mut a: Vec<u8> = vec![0x41, 0x4C, 0x5A, 0x01, 0x0A, 0x00, 0x00, 0x00];
    for (name, payload, truncate_tail) in [
        (&b"first.txt"[..], &b"hello"[..], false),
        (b"second.txt", b"world!", true),
    ] {
        let crc = crc32fast::hash(payload);
        a.extend_from_slice(&[0x42, 0x4C, 0x5A, 0x01]);
        a.extend_from_slice(&(name.len() as u16).to_le_bytes());
        a.push(0x20);
        a.extend_from_slice(&0u32.to_le_bytes());
        a.push(0x40);
        a.push(0x00);
        a.push(0x00);
        a.push(0x00);
        a.extend_from_slice(&crc.to_le_bytes());
        a.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        a.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        a.extend_from_slice(name);
        if truncate_tail {
            a.extend_from_slice(&payload[..payload.len() - 2]);
        } else {
            a.extend_from_slice(payload);
        }
    }
    a
}

#[test]
fn cli_list_fixtures_succeeds() {
    let cases: &[(&str, &str)] = &[
        ("store.alz", "hello.txt"),
        ("normal.alz", "한글파일.txt"),
        ("bzip2.alz", "a.txt"),
        ("bzip2_dlz.alz", "text.txt"),
        ("zip20.alz", "뷁테스트.txt"),
        ("dir_tree.alz", "work/tree/empty_folder"),
        ("split.alz", "large.txt"),
        ("split_store.alz", "part3.bin"),
    ];

    for &(arc, expected_entry) in cases {
        let out = Command::new(BIN)
            .arg("-l")
            .arg(fixture(arc))
            .stdin(Stdio::null())
            .output()
            .expect("run unalz -l");
        assert_eq!(out.status.code(), Some(0), "{arc}: -l failed");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(expected_entry),
            "{arc}: listing missing {expected_entry}: {stdout}"
        );
    }
}

#[test]
fn cli_pipe_and_extract_fixtures_exact_crc() {
    // Pipe from disk archive (plain + encrypted) and stdin (`-`).
    for (arc, pw) in [("normal.alz", None), ("zip20.alz", Some("test1234"))] {
        let mut cmd = Command::new(BIN);
        cmd.arg("-p");
        if let Some(p) = pw {
            cmd.args(["-P", p]);
        }
        cmd.arg(fixture(arc)).arg("hello.txt").stdin(Stdio::null());
        let out = cmd.output().expect("run unalz -p");
        assert_eq!(out.status.code(), Some(0), "{arc}: -p failed");
        assert_eq!(out.stdout.len(), 131);
        assert_eq!(crc32fast::hash(&out.stdout), 0x1b239eb9);
    }

    let store_bytes = fs::read(fixture("store.alz")).expect("read store.alz");
    let mut child = Command::new(BIN)
        .args(["-p", "-", "hello.txt"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn unalz -p -");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(&store_bytes)
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(out.stdout.len(), 131);
    assert_eq!(crc32fast::hash(&out.stdout), 0x1b239eb9);

    // Full extraction via CLI across codecs, encryption, and multi-volume splits.
    #[allow(clippy::type_complexity)]
    let cases: &[(&str, Option<&str>, &[(&str, usize, u32)])] = &[
        (
            "store.alz",
            None,
            &[("hello.txt", 131, 0x1b239eb9), ("empty.txt", 0, 0x00000000)],
        ),
        (
            "normal.alz",
            None,
            &[
                ("large.txt", 131364, 0xfe5598ec),
                ("한글파일.txt", 56, 0xf223d6ec),
            ],
        ),
        ("low.alz", None, &[("binary.bin", 1024, 0xb70b4c26)]),
        ("bzip2.alz", None, &[("a.txt", 2340, 0xcf5af352)]),
        ("bzip2_dlz.alz", None, &[("text.txt", 3600, 0x2c19aec0)]),
        (
            "zip20.alz",
            Some("test1234"),
            &[("subdir/nested/deep.txt", 20, 0xaab59c3d)],
        ),
        (
            "enc_deflate.alz",
            Some("test1234"),
            &[("a.txt", 3150, 0x7a553a9d), ("b.bin", 512, 0x7735137b)],
        ),
        (
            "enc_store.alz",
            Some("test1234"),
            &[("text.txt", 3600, 0x2c19aec0)],
        ),
        (
            "split_store.alz",
            None,
            &[
                ("part0.bin", 40000, 0xcee0afee),
                ("part3.bin", 40000, 0xd0333732),
            ],
        ),
        ("split.alz", None, &[("large.txt", 10_485_774, 0xdee4d582)]),
    ];

    for &(arc, pw, expected) in cases {
        let scratch = ScratchDir::new("unalz_cli_extract");
        let mut cmd = Command::new(BIN);
        cmd.arg("-q");
        if let Some(p) = pw {
            cmd.args(["-P", p]);
        }
        cmd.arg("-d")
            .arg(scratch.path())
            .arg(fixture(arc))
            .stdin(Stdio::null());
        let out = cmd.output().expect("run unalz extract");
        assert_eq!(
            out.status.code(),
            Some(0),
            "{arc}: extract failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        for &(name, len, crc) in expected {
            let bytes = fs::read(scratch.path().join(name))
                .unwrap_or_else(|e| panic!("{arc}: missing {name}: {e}"));
            assert_eq!(bytes.len(), len, "{arc}: {name} wrong length");
            assert_eq!(crc32fast::hash(&bytes), crc, "{arc}: {name} wrong CRC");
        }
    }

    // Standalone directory entry is materialized.
    let scratch_dir = ScratchDir::new("unalz_dir_tree");
    let out = Command::new(BIN)
        .args(["-q", "-d"])
        .arg(scratch_dir.path())
        .arg(fixture("dir_tree.alz"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(scratch_dir.path().join("work/tree/empty_folder").is_dir());
}

#[test]
fn cli_exit_codes_contract_never_blocks_on_tty() {
    let scratch = ScratchDir::new("unalz_exit_codes");

    // 0: complete extraction.
    let ok_path = scratch.path().join("ok.alz");
    fs::write(&ok_path, build_store_alz(b"hello.txt", 0x20, b"hi")).unwrap();
    let out0 = scratch.path().join("out0");
    let res = Command::new(BIN)
        .args(["-q", "-d"])
        .arg(&out0)
        .arg(&ok_path)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(0));
    assert_eq!(fs::read(out0.join("hello.txt")).unwrap(), b"hi");

    // 1: ONLY on truncated archive (both full and selective on truncated entry).
    let trunc_path = scratch.path().join("trunc.alz");
    fs::write(&trunc_path, build_truncated_two_entry_alz()).unwrap();

    let out1 = scratch.path().join("out1");
    let res = Command::new(BIN)
        .args(["-q", "-d"])
        .arg(&out1)
        .arg(&trunc_path)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(1));
    assert_eq!(fs::read(out1.join("first.txt")).unwrap(), b"hello");

    let out1_sel = scratch.path().join("out1_sel");
    let res = Command::new(BIN)
        .args(["-q", "-d"])
        .arg(&out1_sel)
        .arg(&trunc_path)
        .arg("second.txt")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(1));

    // 2: missing archive.
    let res = Command::new(BIN)
        .arg(scratch.path().join("missing.alz"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(2));

    // 2: corrupt archive on disk.
    let corrupt_path = scratch.path().join("corrupt.alz");
    fs::write(&corrupt_path, b"not an alz archive").unwrap();
    let res = Command::new(BIN)
        .args(["-q", "-d"])
        .arg(scratch.path())
        .arg(&corrupt_path)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(2));

    // 2: corrupt archive via stdin.
    let mut child = Command::new(BIN)
        .args(["-q", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(b"corrupt").unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(2));

    // 2: unmatched FILE operand.
    let res = Command::new(BIN)
        .args(["-q", "-d"])
        .arg(scratch.path().join("out_unmatched"))
        .arg(&ok_path)
        .arg("missing.txt")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(2));

    // 2: encrypted archive via stdin without --password (never touches /dev/tty).
    let enc_bytes = fs::read(fixture("zip20.alz")).unwrap();
    let mut child = Command::new(BIN)
        .args(["-q", "-d"])
        .arg(scratch.path().join("out_stdin_enc"))
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(&enc_bytes).unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(2));

    // 2: encrypted archive with wrong --password (never touches /dev/tty).
    let res = Command::new(BIN)
        .args(["-q", "-P", "wrong", "-d"])
        .arg(scratch.path().join("out_wrong_pw"))
        .arg(fixture("zip20.alz"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(2));

    // 2: invalid CLI arguments.
    let res = Command::new(BIN)
        .args(["--unknown-flag", "a.alz"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(2));
}

#[test]
fn black_box_path_safety_and_control_char_sanitization() {
    let scratch = ScratchDir::new("unalz_safety");
    let dest = scratch.path().join("dest");
    fs::create_dir_all(&dest).unwrap();

    // Traversal, dot-only, and non-directory trailing slash entries must fail.
    for (name, attr) in [
        (&b"../escape.txt"[..], 0x20u8),
        (b".", 0x20),
        (b"./.", 0x20),
        (b"dir/", 0x20),
    ] {
        let alz = build_store_alz(name, attr, b"x");
        let arc_path = scratch.path().join("bad_path.alz");
        fs::write(&arc_path, &alz).unwrap();
        let res = Command::new(BIN)
            .args(["-q", "-d"])
            .arg(&dest)
            .arg(&arc_path)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(res.status.code(), Some(2));
    }
    assert!(!scratch.path().join("escape.txt").exists());

    // Control characters in filename are stripped before display/creation.
    let ctrl_alz = build_store_alz(b"hi\x1b[2J\n.txt", 0x20, b"clean");
    let arc_ctrl = scratch.path().join("ctrl.alz");
    fs::write(&arc_ctrl, &ctrl_alz).unwrap();
    let archive = AlzArchive::open(arc_ctrl.to_str().unwrap()).unwrap();
    assert_eq!(archive.entries[0].file_name, "hi[2J.txt");
    let res = Command::new(BIN)
        .args(["-q", "-d"])
        .arg(&dest)
        .arg(&arc_ctrl)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(0));
    assert_eq!(fs::read(dest.join("hi[2J.txt")).unwrap(), b"clean");

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside = scratch.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let victim = outside.join("victim.txt");
        fs::write(&victim, b"safe").unwrap();

        symlink(&outside, dest.join("sub")).unwrap();
        symlink(&victim, dest.join("link.txt")).unwrap();

        for (name, payload) in [(&b"sub/pwn.txt"[..], &b"bad"[..]), (b"link.txt", b"bad")] {
            let arc_path = scratch.path().join("sym.alz");
            fs::write(&arc_path, build_store_alz(name, 0x20, payload)).unwrap();
            let res = Command::new(BIN)
                .args(["-q", "-d"])
                .arg(&dest)
                .arg(&arc_path)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert_eq!(res.status.code(), Some(2));
        }
        assert!(!outside.join("pwn.txt").exists());
        assert_eq!(fs::read(&victim).unwrap(), b"safe");
    }
}
