//! Extractor for the ALZ archive format.
//!
//! Opens ALZ archives (Store, DEFLATE, and ALZ-modified bzip2 entries, with
//! optional traditional ZIP encryption and multi-volume splits) and extracts
//! them to any [`std::io::Write`] sink, into memory, or safely to disk.
//!
//! # Examples
//!
//! ```no_run
//! use unalz::{AlzArchive, ExtractOptions};
//!
//! let mut archive = AlzArchive::open("sample.alz")?;
//! for i in 0..archive.len() {
//!     if !archive.entries()[i].is_directory() {
//!         let bytes = archive.read_entry(i, None)?;
//!         println!("{}: {} bytes", archive.entries()[i].file_name, bytes.len());
//!     }
//! }
//! archive.extract_all("out", &ExtractOptions::default())?;
//! # Ok::<(), unalz::AlzError>(())
//! ```

pub mod archive;
pub(crate) mod crypto;
pub(crate) mod decompress;
pub(crate) mod dostime;
pub(crate) mod encoding;
pub mod error;
pub mod extract;
pub mod multivolume;

pub use archive::{
    ATTR_ARCHIVE, ATTR_DIRECTORY, ATTR_HIDDEN, ATTR_READONLY, ATTR_SYSTEM, AlzArchive,
    AlzFileEntry, CompressionMethod,
};
pub use error::{AlzError, AlzResult};
pub use extract::{ExtractOptions, OverwritePolicy};
pub use multivolume::MultiVolumeReader;
