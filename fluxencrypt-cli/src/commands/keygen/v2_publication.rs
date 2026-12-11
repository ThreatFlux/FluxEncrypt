//! Serialized, staged publication of v2 recipient key pairs.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use fluxencrypt::RecipientKeyPair;
#[cfg(any(windows, test))]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::copy_windows_dacl;
#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub(super) fn lock_keygen_basename(public_path: &Path) -> io::Result<File> {
    unix::lock_keygen_basename(public_path)
}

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
#[cfg(windows)]
pub(super) fn lock_keygen_basename(public_path: &Path) -> io::Result<File> {
    let lock_path = keygen_lock_path(public_path)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)?;
    lock.lock()?;
    Ok(lock)
}

#[cfg(windows)]
fn keygen_lock_path(public_path: &Path) -> io::Result<std::path::PathBuf> {
    let name = public_path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing key basename"))?;
    // The lock uses the public basename as a component on the same volume.
    // Filesystem case and Unicode name equivalence then match the public key,
    // and the component is no longer than a valid public-key filename.
    let directory = public_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(".fluxencrypt-keygen-locks");
    match fs::create_dir(&directory) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            if !fs::symlink_metadata(&directory)?.file_type().is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "keygen lock directory must be a real directory",
                ));
            }
        }
        Err(error) => return Err(error),
    }
    fluxencrypt::publication_path(&directory.join(name))
}

#[cfg(all(unix, test))]
fn keygen_lock_path(public_path: &Path) -> io::Result<std::path::PathBuf> {
    let name = public_path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing key basename"))?;
    Ok(public_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(".fluxencrypt-keygen-locks-v2")
        .join(name))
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
        if let Some(source) = source {
            access::copy_unix_access(source, temporary.as_file())?;
        } else {
            let probe = tempfile::Builder::new()
                .permissions(fs::Permissions::from_mode(0o666))
                .tempfile_in(parent)?;
            #[cfg(target_os = "linux")]
            let copy_acl = access::linux_acl_supported(probe.as_file())?;
            #[cfg(target_os = "macos")]
            let copy_acl = true;
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            let copy_acl = false;
            if copy_acl {
                access::copy_unix_access(probe.as_file(), temporary.as_file())?;
            } else {
                // Filesystems without POSIX ACL support and other Unix targets
                // can preserve an ordinary first publication's creation mode.
                // Rotations still require exact ACL preservation above.
                temporary
                    .as_file()
                    .set_permissions(probe.as_file().metadata()?.permissions())?;
            }
        }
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
    access::copy_unix_access(source, backup.as_file())?;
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

#[cfg(unix)]
mod access;
#[cfg(all(test, unix))]
mod access_tests;
#[cfg(test)]
mod lock_tests;
#[cfg(test)]
mod tests;
#[cfg(all(test, unix))]
mod unix_tests;
