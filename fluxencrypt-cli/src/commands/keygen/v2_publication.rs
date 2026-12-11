//! Serialized, staged publication of v2 recipient key pairs.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use fluxencrypt::RecipientKeyPair;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
pub(super) struct ExistingTargets {
    public: bool,
    private: bool,
}

impl ExistingTargets {
    pub(super) fn inspect(public: &Path, private: &Path) -> io::Result<Self> {
        Ok(Self {
            public: public.try_exists()?,
            private: private.try_exists()?,
        })
    }
}

/// The persistent lock file keeps the inode stable for other CLI processes.
/// Closing the returned handle releases the OS lock, including on early error.
pub(super) fn lock_keygen_basename(public_path: &Path) -> io::Result<File> {
    let name = public_path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing key basename"))?;
    let mut lock_name = std::ffi::OsString::from(".");
    lock_name.push(name);
    lock_name.push(".lock");
    let lock_path = public_path.with_file_name(lock_name);
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)?;
    lock.lock()?;
    Ok(lock)
}

pub(super) fn write_v2_keypair(
    pair: &RecipientKeyPair,
    public_path: &Path,
    private_path: &Path,
    existing: ExistingTargets,
    base64: bool,
) -> anyhow::Result<()> {
    let raw_private = Zeroizing::new(pair.private_key().to_bytes());
    let encoded_private = base64.then(|| Zeroizing::new(STANDARD.encode(&*raw_private)));
    let private_bytes = encoded_private
        .as_ref()
        .map(|value| value.as_bytes())
        .unwrap_or_else(|| raw_private.as_slice());
    let public_bytes = pair.public_key().to_bytes();
    let public_bytes = if base64 {
        STANDARD.encode(public_bytes).into_bytes()
    } else {
        public_bytes
    };

    // Both bundles are fully written and synced before either public name changes.
    let staged_public = stage_public(public_path, &public_bytes)?;
    let staged_private = stage_private(private_path, private_bytes)?;
    publish_staged(
        staged_public,
        staged_private,
        public_path,
        private_path,
        existing,
        persist,
    )
}

fn publish_staged(
    staged_public: NamedTempFile,
    staged_private: NamedTempFile,
    public_path: &Path,
    private_path: &Path,
    existing: ExistingTargets,
    publish_private: impl FnOnce(NamedTempFile, &Path, bool) -> io::Result<File>,
) -> anyhow::Result<()> {
    let backup = existing
        .public
        .then(|| backup_public(public_path))
        .transpose()?;
    persist(staged_public, public_path, existing.public)?;
    if let Err(private_error) = publish_private(staged_private, private_path, existing.private) {
        if let Err(rollback_error) = rollback_public(public_path, backup) {
            return Err(anyhow::anyhow!(
                "Private key publication failed: {private_error}; public key rollback failed: {rollback_error}"
            ));
        }
        return Err(private_error.into());
    }
    Ok(())
}

fn stage_public(path: &Path, bytes: &[u8]) -> io::Result<NamedTempFile> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut temporary = NamedTempFile::new_in(parent)?;
    temporary.write_all(bytes)?;
    temporary.as_file_mut().sync_all()?;
    Ok(temporary)
}

pub(super) fn stage_private(path: &Path, bytes: &[u8]) -> io::Result<NamedTempFile> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut temporary = fluxencrypt::secure_tempfile_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temporary
            .as_file_mut()
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    temporary.write_all(bytes)?;
    temporary.as_file_mut().sync_all()?;
    Ok(temporary)
}

fn backup_public(path: &Path) -> io::Result<NamedTempFile> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    // An existing public path may contain arbitrary user data or be a symlink.
    let mut backup = fluxencrypt::secure_tempfile_in(parent)?;
    let mut source = File::open(path)?;
    io::copy(&mut source, backup.as_file_mut())?;
    backup.as_file_mut().sync_all()?;
    Ok(backup)
}

fn persist(temporary: NamedTempFile, path: &Path, existed: bool) -> io::Result<File> {
    let result = if existed {
        temporary.persist(path)
    } else {
        temporary.persist_noclobber(path)
    };
    result.map_err(|error| error.error)
}

fn rollback_public(path: &Path, backup: Option<NamedTempFile>) -> io::Result<()> {
    if let Some(backup) = backup {
        backup.persist(path).map_err(|error| error.error)?;
    } else {
        std::fs::remove_file(path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fluxencrypt::RecipientSuite;

    #[test]
    fn same_basename_is_locked_across_distinct_handles() {
        let directory = tempfile::tempdir().unwrap();
        let public = directory.path().join("recipient.pub");
        let first = lock_keygen_basename(&public).unwrap();
        let second = OpenOptions::new()
            .read(true)
            .write(true)
            .open(directory.path().join(".recipient.pub.lock"))
            .unwrap();
        assert!(matches!(
            second.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        drop(first);
        second.try_lock().unwrap();
    }

    #[test]
    fn failed_private_publication_restores_previous_public_key() {
        let directory = tempfile::tempdir().unwrap();
        let public = directory.path().join("recipient.pub");
        let private = directory.path().join("recipient.fek");
        std::fs::write(&public, b"previous public key").unwrap();
        std::fs::create_dir(&private).unwrap();
        let existing = ExistingTargets::inspect(&public, &private).unwrap();
        let pair = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();

        assert!(write_v2_keypair(&pair, &public, &private, existing, false).is_err());
        assert_eq!(std::fs::read(&public).unwrap(), b"previous public key");
        assert!(private.is_dir());
    }

    #[test]
    fn forced_rotation_failure_keeps_previous_pair() {
        let directory = tempfile::tempdir().unwrap();
        let public = directory.path().join("recipient.pub");
        let private = directory.path().join("recipient.fek");
        let previous = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
        std::fs::write(&public, previous.public_key().to_bytes()).unwrap();
        std::fs::write(&private, previous.private_key().to_bytes()).unwrap();
        let prior_public = std::fs::read(&public).unwrap();
        let prior_private = std::fs::read(&private).unwrap();
        let next = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
        let staged_public = stage_public(&public, &next.public_key().to_bytes()).unwrap();
        let staged_private = stage_private(&private, &next.private_key().to_bytes()).unwrap();
        let existing = ExistingTargets::inspect(&public, &private).unwrap();

        let result = publish_staged(
            staged_public,
            staged_private,
            &public,
            &private,
            existing,
            |_, _, _| Err(io::Error::other("injected private publication failure")),
        );
        assert!(result.is_err());
        assert_eq!(std::fs::read(&public).unwrap(), prior_public);
        assert_eq!(std::fs::read(&private).unwrap(), prior_private);
    }

    #[test]
    fn absent_public_path_cannot_be_clobbered_after_check() {
        let directory = tempfile::tempdir().unwrap();
        let public = directory.path().join("recipient.pub");
        let private = directory.path().join("recipient.fek");
        let existing = ExistingTargets::inspect(&public, &private).unwrap();
        std::fs::write(&public, b"other writer's public key").unwrap();
        let pair = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();

        assert!(write_v2_keypair(&pair, &public, &private, existing, false).is_err());
        assert_eq!(
            std::fs::read(&public).unwrap(),
            b"other writer's public key"
        );
        assert!(!private.exists());
    }
}
