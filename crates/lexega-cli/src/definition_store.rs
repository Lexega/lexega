// Copyright (c) 2025-2026 Lexega LLC
// SPDX-License-Identifier: BUSL-1.1

//! The file of definitions beside a catalog snapshot: a zip archive with an
//! entry for each distinct text, named by the SHA-256 of its bytes. A text is
//! read when it is asked for, and never believed: it is refused where its
//! size or its hash is not what the snapshot says.

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use lexega_core::catalog::{CatalogError, DefinitionStore, TextHeld};
use sha2::{Digest, Sha256};
use zip::ZipArchive;

/// The file of definitions beside the snapshot at `snapshot`.
pub fn path_beside(snapshot: &Path) -> PathBuf {
    let mut path = snapshot.as_os_str().to_owned();
    path.push(".defs");
    PathBuf::from(path)
}

pub struct ZipStore {
    archive: Mutex<ZipArchive<BufReader<File>>>,
}

fn corrupt(sha256: &str, reason: impl Into<String>) -> CatalogError {
    CatalogError::Corrupt {
        sha256: sha256.to_string(),
        reason: reason.into(),
    }
}

/// How a snapshot refers to `text` where a store holds it.
pub fn as_stored(text: &str) -> TextHeld {
    TextHeld::Stored {
        sha256: format!("{:x}", Sha256::digest(text)),
        size: text.len() as u64,
    }
}

impl ZipStore {
    /// The store beside the snapshot at `snapshot`; none where there is no
    /// such file.
    pub fn beside(snapshot: &Path) -> Result<Option<Self>, CatalogError> {
        let path = path_beside(snapshot);
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(CatalogError::Io(e)),
        };
        let archive = ZipArchive::new(BufReader::new(file)).map_err(|e| {
            CatalogError::Parse(format!(
                "'{}' is not a file of definitions: {e}",
                path.display()
            ))
        })?;
        Ok(Some(Self {
            archive: Mutex::new(archive),
        }))
    }
}

impl DefinitionStore for ZipStore {
    fn text(&self, sha256: &str, size: u64) -> Result<Arc<str>, CatalogError> {
        let mut archive = self.archive.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = archive
            .by_name(sha256)
            .map_err(|e| corrupt(sha256, e.to_string()))?;
        // One byte more than it should have tells a text that is too long,
        // whatever the archive says of its size.
        let mut bytes = Vec::new();
        entry
            .take(size.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| corrupt(sha256, e.to_string()))?;
        if bytes.len() as u64 != size {
            return Err(corrupt(sha256, "it is not as long as the snapshot says"));
        }
        if format!("{:x}", Sha256::digest(&bytes)) != sha256 {
            return Err(corrupt(sha256, "its text was changed"));
        }
        String::from_utf8(bytes)
            .map(Arc::from)
            .map_err(|_| corrupt(sha256, "it is not UTF-8 text"))
    }
}
