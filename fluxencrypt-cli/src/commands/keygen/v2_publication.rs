//! Serialized, staged publication of v2 recipient key pairs.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use fluxencrypt::RecipientKeyPair;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::copy_windows_dacl;

// Existing public bundles are only a few KiB. Reject ordinary special-file
// paths and bound copies of preexisting files to avoid unbounded disk use.
const MAX_EXISTING_PUBLIC_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Copy)]
pub(super) struct ExistingTargets {
    public: bool,
    private: bool,
}

struct PublicationTargets<'a> {
    public: &'a Path,
    private: &'a Path,
    existing: ExistingTargets,
}

impl ExistingTargets {
    pub(super) fn inspect(public: &Path, private: &Path) -> io::Result<Self> {
        let public_exists = match fs::symlink_metadata(public) {
            Ok(metadata) => {
                if !metadata.file_type().is_file() || metadata.len() > MAX_EXISTING_PUBLIC_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "existing public key path must be a regular file no larger than 1 MiB",
                    ));
                }
                true
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => return Err(error),
        };
        Ok(Self {
            public: public_exists,
            private: private.try_exists()?,
        })
    }
}

fn validate_public_source(source: &File) -> io::Result<u64> {
    let metadata = source.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_EXISTING_PUBLIC_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "existing public key path must be a regular file no larger than 1 MiB",
        ));
    }
    Ok(metadata.len())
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
    let source_public = if existing.public {
        let source = File::open(public_path)?;
        validate_public_source(&source)?;
        Some(source)
    } else {
        None
    };
    let staged_public = stage_public(public_path, &public_bytes, source_public.as_ref())?;
    let staged_private = stage_private(private_path, private_bytes)?;
    let backup = source_public
        .as_ref()
        .map(|source| backup_public(public_path, source))
        .transpose()?;
    drop(source_public);
    publish_staged(
        staged_public,
        staged_private,
        backup,
        PublicationTargets {
            public: public_path,
            private: private_path,
            existing,
        },
        persist,
    )
}

fn publish_staged(
    staged_public: NamedTempFile,
    staged_private: NamedTempFile,
    backup: Option<NamedTempFile>,
    targets: PublicationTargets<'_>,
    publish_private: impl FnOnce(NamedTempFile, &Path, bool) -> io::Result<File>,
) -> anyhow::Result<()> {
    persist(staged_public, targets.public, targets.existing.public)?;
    if let Err(private_error) =
        publish_private(staged_private, targets.private, targets.existing.private)
    {
        if let Err(rollback_error) = rollback_public(targets.public, backup) {
            return Err(anyhow::anyhow!(
                "Private key publication failed: {private_error}; public key rollback failed: {rollback_error}"
            ));
        }
        return Err(private_error.into());
    }
    Ok(())
}

fn stage_public(path: &Path, bytes: &[u8], source: Option<&File>) -> io::Result<NamedTempFile> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    #[cfg(windows)]
    let mut temporary = fluxencrypt::secure_tempfile_in(parent)?;
    #[cfg(not(windows))]
    let mut temporary = NamedTempFile::new_in(parent)?;

    temporary.write_all(bytes)?;
    temporary.as_file_mut().sync_all()?;
    #[cfg(windows)]
    {
        // An empty ordinary tempfile supplies inherited access for a new
        // public key. Rotations retain the existing public key's DACL.
        let probe = if source.is_none() {
            Some(NamedTempFile::new_in(parent)?)
        } else {
            None
        };
        let acl_source = source.unwrap_or_else(|| probe.as_ref().unwrap().as_file());
        copy_windows_dacl(acl_source, temporary.as_file())?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        // A new public file retains the ordinary 0666-and-umask creation mode.
        // The empty probe applies the umask without making incomplete key data
        // readable. A rotation retains the previous public file's mode.
        let permissions = if let Some(source) = source {
            source.metadata()?.permissions()
        } else {
            let probe = tempfile::Builder::new()
                .permissions(fs::Permissions::from_mode(0o666))
                .tempfile_in(parent)?;
            probe.as_file().metadata()?.permissions()
        };
        temporary.as_file().set_permissions(permissions)?;
        temporary.as_file().sync_all()?;
    }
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

fn backup_public(path: &Path, source: &File) -> io::Result<NamedTempFile> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let expected_len = validate_public_source(source)?;
    let mut backup = fluxencrypt::secure_tempfile_in(parent)?;
    // The source and backup handles pin the two files, including on Windows.
    // The limit also bounds a source that grows after the first metadata read.
    let copied = io::copy(
        &mut source.take(MAX_EXISTING_PUBLIC_BYTES + 1),
        backup.as_file_mut(),
    )?;
    if copied != expected_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "existing public key changed during backup",
        ));
    }
    backup.as_file().sync_all()?;
    #[cfg(windows)]
    copy_windows_dacl(source, backup.as_file())?;
    #[cfg(unix)]
    backup
        .as_file()
        .set_permissions(source.metadata()?.permissions())?;
    backup.as_file().sync_all()?;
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
        if let Err(error) = backup.persist(path) {
            // The backup is the only remaining copy of the old public key.
            // Keep it on disk and include its path for manual recovery.
            let mut recovery = error.file.into_temp_path();
            recovery.disable_cleanup(true);
            return Err(io::Error::new(
                error.error.kind(),
                format!(
                    "{}; previous public key retained at {}",
                    error.error,
                    recovery.display()
                ),
            ));
        }
    } else {
        std::fs::remove_file(path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fluxencrypt::RecipientSuite;

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[cfg(windows)]
    fn acl(path: &Path) -> Vec<String> {
        let output = std::process::Command::new("icacls")
            .arg(path)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let listing = String::from_utf8(output.stdout).unwrap();
        listing
            .strip_prefix(path.to_str().unwrap())
            .unwrap()
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with("Successfully processed"))
            .map(str::to_owned)
            .collect()
    }

    #[cfg(windows)]
    fn grant_users_read(path: &Path) {
        let output = std::process::Command::new("icacls")
            .arg(path)
            .args(["/grant", "*S-1-5-32-545:R"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }

    #[cfg(windows)]
    fn protect_acl(path: &Path) {
        let output = std::process::Command::new("icacls")
            .arg(path)
            .arg("/inheritance:d")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }

    #[test]
    fn new_public_key_has_normal_file_permissions() {
        let directory = tempfile::tempdir().unwrap();
        let public = directory.path().join("recipient.pub");
        let private = directory.path().join("recipient.fek");
        let pair = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
        #[cfg(unix)]
        let expected_mode = {
            let reference = directory.path().join("reference.pub");
            fs::write(&reference, b"reference public key").unwrap();
            mode(&reference)
        };
        #[cfg(windows)]
        let expected_acl = {
            let reference = directory.path().join("reference.pub");
            fs::write(&reference, b"reference public key").unwrap();
            acl(&reference)
        };

        write_v2_keypair(
            &pair,
            &public,
            &private,
            ExistingTargets::inspect(&public, &private).unwrap(),
            false,
        )
        .unwrap();
        #[cfg(unix)]
        assert_eq!(mode(&public), expected_mode);
        #[cfg(windows)]
        {
            // Windows may mark the same effective ACEs as inherited or explicit
            // depending on how the temporary directory was created.
            let effective_acl = |entries: Vec<String>| {
                entries
                    .into_iter()
                    .map(|entry| entry.replace("(I)", ""))
                    .collect::<Vec<_>>()
            };
            assert_eq!(effective_acl(acl(&public)), effective_acl(expected_acl));
        }
        assert_eq!(fs::read(&public).unwrap(), pair.public_key().to_bytes());
    }

    #[test]
    fn forced_rotation_preserves_public_permissions() {
        let directory = tempfile::tempdir().unwrap();
        let public = directory.path().join("recipient.pub");
        let private = directory.path().join("recipient.fek");
        fs::write(&public, b"previous public key").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&public, fs::Permissions::from_mode(0o640)).unwrap();
        }
        #[cfg(windows)]
        grant_users_read(&public);
        #[cfg(windows)]
        let old_acl = acl(&public);
        let pair = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();

        write_v2_keypair(
            &pair,
            &public,
            &private,
            ExistingTargets::inspect(&public, &private).unwrap(),
            false,
        )
        .unwrap();
        assert_eq!(fs::read(&public).unwrap(), pair.public_key().to_bytes());
        #[cfg(unix)]
        assert_eq!(mode(&public), 0o640);
        #[cfg(windows)]
        assert_eq!(acl(&public), old_acl);
    }

    #[test]
    fn existing_public_path_must_be_regular_and_bounded() {
        let directory = tempfile::tempdir().unwrap();
        let public = directory.path().join("recipient.pub");
        let private = directory.path().join("recipient.fek");
        fs::create_dir(&public).unwrap();
        assert_eq!(
            ExistingTargets::inspect(&public, &private)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        fs::remove_dir(&public).unwrap();
        File::create(&public)
            .unwrap()
            .set_len(MAX_EXISTING_PUBLIC_BYTES + 1)
            .unwrap();
        assert_eq!(
            ExistingTargets::inspect(&public, &private)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }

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
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&public, fs::Permissions::from_mode(0o644)).unwrap();
        }
        #[cfg(windows)]
        grant_users_read(&public);
        #[cfg(windows)]
        protect_acl(&public);
        #[cfg(windows)]
        let old_acl = acl(&public);
        std::fs::create_dir(&private).unwrap();
        let existing = ExistingTargets::inspect(&public, &private).unwrap();
        let pair = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();

        assert!(write_v2_keypair(&pair, &public, &private, existing, false).is_err());
        assert_eq!(std::fs::read(&public).unwrap(), b"previous public key");
        #[cfg(unix)]
        assert_eq!(mode(&public), 0o644);
        #[cfg(windows)]
        assert_eq!(acl(&public), old_acl);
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
        let source = File::open(&public).unwrap();
        let staged_public =
            stage_public(&public, &next.public_key().to_bytes(), Some(&source)).unwrap();
        let staged_private = stage_private(&private, &next.private_key().to_bytes()).unwrap();
        let existing = ExistingTargets::inspect(&public, &private).unwrap();
        let backup = backup_public(&public, &source).unwrap();
        drop(source);

        let result = publish_staged(
            staged_public,
            staged_private,
            Some(backup),
            PublicationTargets {
                public: &public,
                private: &private,
                existing,
            },
            |_, _, _| Err(io::Error::other("injected private publication failure")),
        );
        assert!(result.is_err());
        assert_eq!(std::fs::read(&public).unwrap(), prior_public);
        assert_eq!(std::fs::read(&private).unwrap(), prior_private);
    }

    #[test]
    fn rollback_failure_retains_public_backup_for_recovery() {
        let directory = tempfile::tempdir().unwrap();
        let public = directory.path().join("recipient.pub");
        let private = directory.path().join("recipient.fek");
        fs::write(&public, b"previous public key").unwrap();
        let source = File::open(&public).unwrap();
        let pair = RecipientKeyPair::generate(RecipientSuite::P256).unwrap();
        let staged_public =
            stage_public(&public, &pair.public_key().to_bytes(), Some(&source)).unwrap();
        let staged_private = stage_private(&private, &pair.private_key().to_bytes()).unwrap();
        let backup = backup_public(&public, &source).unwrap();
        drop(source);
        let existing = ExistingTargets::inspect(&public, &private).unwrap();

        let error = publish_staged(
            staged_public,
            staged_private,
            Some(backup),
            PublicationTargets {
                public: &public,
                private: &private,
                existing,
            },
            |_, _, _| {
                fs::remove_file(&public).unwrap();
                fs::create_dir(&public).unwrap();
                Err(io::Error::other("injected private publication failure"))
            },
        )
        .err()
        .unwrap()
        .to_string();
        let recovery = error
            .split("previous public key retained at ")
            .nth(1)
            .unwrap();
        assert_eq!(fs::read(recovery).unwrap(), b"previous public key");
        assert!(public.is_dir());
        assert!(!private.exists());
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
