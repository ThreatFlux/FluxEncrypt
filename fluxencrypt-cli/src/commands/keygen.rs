//! Key generation command implementation.

use crate::commands::CommandResult;
use crate::utils::{confirm_overwrite, create_output_directory};
use clap::Args;
use colored::*;
use dialoguer::{Confirm, Input, Select};
use fluxencrypt::config::RsaKeySize;
use fluxencrypt::keys::{
    KeyPair,
    storage::{KeyStorage, StorageOptions},
};
use fluxencrypt::{RecipientKeyPair, RecipientSuite};
#[cfg(unix)]
use std::fs::OpenOptions;
#[cfg(unix)]
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Generate a v2 recipient key pair (or explicitly select legacy RSA)
#[derive(Args)]
pub struct KeygenCommand {
    /// Output directory for the key files
    #[arg(
        short,
        long,
        default_value = ".",
        help = "Output directory for generated keys"
    )]
    output_dir: PathBuf,

    /// Base name for key files (without extension)
    #[arg(
        short = 'n',
        long,
        default_value = "fluxencrypt_key",
        help = "Base name for key files"
    )]
    name: String,

    /// RSA key size in bits; selecting this also explicitly selects legacy RSA
    #[arg(short = 's', long, value_parser = parse_key_size, conflicts_with = "suite", help = "Legacy RSA key size (2048, 3072, or 4096)")]
    key_size: Option<RsaKeySize>,

    /// V2 recipient suite (default: hybrid-p256-mlkem768)
    #[arg(long, value_parser = crate::commands::v2::parse_suite, conflicts_with = "legacy_rsa")]
    suite: Option<RecipientSuite>,

    /// Generate an RSA key pair for legacy interoperability
    #[arg(long, conflicts_with = "suite")]
    legacy_rsa: bool,

    /// Overwrite existing key files without prompting
    #[arg(long, help = "Overwrite existing files without confirmation")]
    force: bool,

    /// Interactive mode for guided key generation
    #[arg(short, long, help = "Interactive mode with prompts")]
    interactive: bool,

    /// Password to encrypt the private key
    #[arg(short, long, help = "Password to encrypt the private key")]
    password: Option<String>,

    /// Show the generated public key
    #[arg(long, help = "Display the generated public key")]
    show_public: bool,

    /// Output keys in base64 format
    #[arg(long, help = "Save keys in base64 encoded format")]
    base64: bool,
}

/// Parse key size argument
fn parse_key_size(s: &str) -> Result<RsaKeySize, String> {
    match s {
        "2048" => Ok(RsaKeySize::Rsa2048),
        "3072" => Ok(RsaKeySize::Rsa3072),
        "4096" => Ok(RsaKeySize::Rsa4096),
        _ => Err(format!(
            "Invalid key size: {}. Must be 2048, 3072, or 4096",
            s
        )),
    }
}

pub fn execute(cmd: KeygenCommand) -> CommandResult {
    if !cmd.legacy_rsa && cmd.key_size.is_none() {
        return execute_v2(cmd);
    }

    let KeygenCommand {
        output_dir,
        name,
        key_size,
        force,
        interactive,
        password,
        show_public,
        base64,
        suite: _,
        legacy_rsa: _,
    } = cmd;

    // Get final parameters (interactive or default)
    let (final_name, final_key_size, final_password) =
        get_final_parameters(&name, key_size, password, interactive)?;

    // Setup file paths
    let (public_key_path, private_key_path) = setup_file_paths(&output_dir, &final_name)?;

    // Check existing files
    check_existing_files(&public_key_path, &private_key_path, force)?;

    // Generate key pair
    let keypair = generate_keypair(final_key_size)?;

    // Save keys
    save_keys(
        &keypair,
        &public_key_path,
        &private_key_path,
        final_password.clone(),
        force,
        base64,
    )?;

    // Display results
    display_results(
        &public_key_path,
        &private_key_path,
        final_password,
        show_public,
        &keypair,
    )?;

    Ok(())
}

fn execute_v2(cmd: KeygenCommand) -> CommandResult {
    let suite = select_v2_suite(&cmd)?;
    create_output_directory(&cmd.output_dir)?;
    let public_path = cmd.output_dir.join(format!("{}.pub", cmd.name));
    let private_path = cmd.output_dir.join(format!("{}.fek", cmd.name));
    check_existing_files(&public_path, &private_path, cmd.force)?;

    let pair = RecipientKeyPair::generate(suite)?;
    write_v2_keypair(&pair, &public_path, &private_path, cmd.base64)?;
    println!("Generated {} recipient keys", suite.name());
    println!("  Public key: {}", public_path.display());
    println!("  Private key: {}", private_path.display());
    if cmd.show_public {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        println!("{}", STANDARD.encode(pair.public_key().to_bytes()));
    }
    Ok(())
}

fn select_v2_suite(cmd: &KeygenCommand) -> anyhow::Result<RecipientSuite> {
    if cmd.password.is_some() {
        return Err(anyhow::anyhow!(
            "Password-protected v2 private key export is not available; choose a protected key store"
        ));
    }
    if cmd.interactive && cmd.suite.is_some() {
        return Err(anyhow::anyhow!(
            "--interactive cannot be combined with --suite"
        ));
    }
    if cmd.interactive {
        const LABELS: [&str; 7] = [
            "P-256 + ML-KEM-768 (default)",
            "P-384 + ML-KEM-1024",
            "P-256 only",
            "P-384 only",
            "ML-KEM-512 only",
            "ML-KEM-768 only",
            "ML-KEM-1024 only",
        ];
        let suites = [
            RecipientSuite::HybridP256MlKem768,
            RecipientSuite::HybridP384MlKem1024,
            RecipientSuite::P256,
            RecipientSuite::P384,
            RecipientSuite::MlKem512,
            RecipientSuite::MlKem768,
            RecipientSuite::MlKem1024,
        ];
        let selection = Select::new()
            .with_prompt("Recipient suite")
            .items(LABELS)
            .default(0)
            .interact()?;
        Ok(suites[selection])
    } else {
        Ok(cmd.suite.unwrap_or_default())
    }
}

fn write_v2_keypair(
    pair: &RecipientKeyPair,
    public_path: &Path,
    private_path: &Path,
    base64: bool,
) -> CommandResult {
    let public_bytes = pair.public_key().to_bytes();
    let private_bytes = Zeroizing::new(pair.private_key().to_bytes());
    if base64 {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        std::fs::write(public_path, STANDARD.encode(&public_bytes))?;
        let encoded = Zeroizing::new(STANDARD.encode(&*private_bytes));
        write_private_bytes_securely(private_path, encoded.as_bytes())?;
    } else {
        std::fs::write(public_path, &public_bytes)?;
        write_private_bytes_securely(private_path, &private_bytes)?;
    }
    Ok(())
}

fn write_private_bytes_securely(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write as _;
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
    temporary.persist(path).map_err(|error| error.error)?;
    Ok(())
}

/// Run interactive key generation with prompts
fn run_interactive_keygen(
    default_name: &str,
    default_key_size: Option<RsaKeySize>,
) -> anyhow::Result<(String, RsaKeySize, Option<String>)> {
    println!("{}", "=== Interactive Key Generation ===".cyan().bold());

    let name = prompt_key_name(default_name)?;
    let key_size = prompt_key_size(default_key_size)?;
    let password = prompt_password()?;

    display_summary(&name, key_size, &password)?;
    confirm_generation()?;

    Ok((name, key_size, password))
}

/// Prompt for key name
fn prompt_key_name(default_name: &str) -> anyhow::Result<String> {
    let name: String = Input::new()
        .with_prompt("Key name")
        .default(default_name.to_string())
        .interact()?;
    Ok(name)
}

/// Prompt for key size selection
fn prompt_key_size(default_key_size: Option<RsaKeySize>) -> anyhow::Result<RsaKeySize> {
    let key_size_options = vec![
        "2048 bits (recommended)",
        "3072 bits",
        "4096 bits (maximum security)",
    ];
    let default_selection = match default_key_size.unwrap_or(RsaKeySize::Rsa4096) {
        RsaKeySize::Rsa2048 => 0,
        RsaKeySize::Rsa3072 => 1,
        RsaKeySize::Rsa4096 => 2,
    };

    let key_size_selection = Select::new()
        .with_prompt("RSA key size")
        .items(&key_size_options)
        .default(default_selection)
        .interact()?;

    let key_size = match key_size_selection {
        0 => RsaKeySize::Rsa2048,
        1 => RsaKeySize::Rsa3072,
        2 => RsaKeySize::Rsa4096,
        _ => unreachable!(),
    };

    Ok(key_size)
}

/// Prompt for password protection
fn prompt_password() -> anyhow::Result<Option<String>> {
    let use_password = Confirm::new()
        .with_prompt("Encrypt private key with password?")
        .default(false)
        .interact()?;

    if use_password {
        let password: String = dialoguer::Password::new()
            .with_prompt("Private key password")
            .with_confirmation("Confirm password", "Passwords don't match")
            .interact()?;
        Ok(Some(password))
    } else {
        Ok(None)
    }
}

/// Display generation summary
fn display_summary(
    name: &str,
    key_size: RsaKeySize,
    password: &Option<String>,
) -> anyhow::Result<()> {
    println!("\n{}", "=== Generation Summary ===".cyan().bold());
    println!("Key name: {}", name.bold());
    println!(
        "Key size: {} bits",
        usize::from(key_size).to_string().bold()
    );
    println!(
        "Password protected: {}",
        if password.is_some() {
            "Yes".green()
        } else {
            "No".yellow()
        }
    );
    Ok(())
}

/// Confirm final generation
fn confirm_generation() -> anyhow::Result<()> {
    if !Confirm::new()
        .with_prompt("Generate key pair with these settings?")
        .default(true)
        .interact()?
    {
        return Err(anyhow::anyhow!("Key generation cancelled by user"));
    }
    Ok(())
}

/// Get final parameters based on interactive mode or defaults
fn get_final_parameters(
    name: &str,
    key_size: Option<RsaKeySize>,
    password: Option<String>,
    interactive: bool,
) -> anyhow::Result<(String, RsaKeySize, Option<String>)> {
    if interactive {
        run_interactive_keygen(name, key_size)
    } else {
        Ok((
            name.to_string(),
            key_size.unwrap_or(RsaKeySize::Rsa4096),
            password,
        ))
    }
}

/// Setup file paths and create output directory
fn setup_file_paths(
    output_dir: &std::path::Path,
    name: &str,
) -> anyhow::Result<(PathBuf, PathBuf)> {
    create_output_directory(output_dir)?;
    let public_key_path = output_dir.join(format!("{}.pub", name));
    let private_key_path = output_dir.join(format!("{}.pem", name));
    Ok((public_key_path, private_key_path))
}

/// Check if files exist and confirm overwrite if needed
fn check_existing_files(
    public_key_path: &Path,
    private_key_path: &Path,
    force: bool,
) -> anyhow::Result<()> {
    if force {
        return Ok(());
    }

    if public_key_path.exists() && !confirm_overwrite(public_key_path)? {
        println!("{}", "Key generation cancelled.".yellow());
        return Err(anyhow::anyhow!("Operation cancelled by user"));
    }
    if private_key_path.exists() && !confirm_overwrite(private_key_path)? {
        println!("{}", "Key generation cancelled.".yellow());
        return Err(anyhow::anyhow!("Operation cancelled by user"));
    }

    Ok(())
}

/// Generate the RSA key pair
fn generate_keypair(key_size: RsaKeySize) -> anyhow::Result<KeyPair> {
    println!(
        "{}",
        format!("Generating {}-bit RSA key pair...", usize::from(key_size)).cyan()
    );

    let keypair = KeyPair::generate(key_size.into())
        .map_err(|e| anyhow::anyhow!("Failed to generate key pair: {}", e))?;

    println!("{}", "✓ Key pair generated successfully".green());
    Ok(keypair)
}

/// Save keys in either base64 or PEM format
fn save_keys(
    keypair: &KeyPair,
    public_key_path: &Path,
    private_key_path: &Path,
    password: Option<String>,
    force: bool,
    base64: bool,
) -> anyhow::Result<()> {
    let options = StorageOptions {
        overwrite: force,
        password: password.clone(),
        ..Default::default()
    };

    if base64 {
        save_keys_base64(keypair, public_key_path, private_key_path, &options)?;
    } else {
        save_keys_pem(keypair, public_key_path, private_key_path, &options)?;
    }

    Ok(())
}

/// Save keys in base64 format
fn save_keys_base64(
    keypair: &KeyPair,
    public_key_path: &Path,
    private_key_path: &Path,
    options: &StorageOptions,
) -> anyhow::Result<()> {
    println!("{}", "Saving keys in base64 format...".cyan());

    let public_pem = keypair
        .public_key()
        .to_pem()
        .map_err(|e| anyhow::anyhow!("Failed to encode public key: {}", e))?;
    let private_pem = if let Some(ref pwd) = options.password {
        keypair
            .private_key()
            .to_encrypted_pem(pwd)
            .map_err(|e| anyhow::anyhow!("Failed to encode private key: {}", e))?
    } else {
        keypair
            .private_key()
            .to_pem()
            .map_err(|e| anyhow::anyhow!("Failed to encode private key: {}", e))?
    };

    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let public_b64 = STANDARD.encode(&public_pem);
    let private_b64 = STANDARD.encode(&private_pem);

    std::fs::write(public_key_path, public_b64)
        .map_err(|e| anyhow::anyhow!("Failed to save public key: {}", e))?;
    write_private_key_securely(private_key_path, &private_b64)?;

    Ok(())
}

/// Write private key data with restrictive file permissions.
fn write_private_key_securely(
    private_key_path: &Path,
    private_key_data: &str,
) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(private_key_path)
            .map_err(|e| anyhow::anyhow!("Failed to save private key: {}", e))?;

        file.write_all(private_key_data.as_bytes())
            .map_err(|e| anyhow::anyhow!("Failed to save private key: {}", e))?;
    }

    #[cfg(not(unix))]
    {
        std::fs::write(private_key_path, private_key_data)
            .map_err(|e| anyhow::anyhow!("Failed to save private key: {}", e))?;
    }

    Ok(())
}

/// Save keys in PEM format
fn save_keys_pem(
    keypair: &KeyPair,
    public_key_path: &Path,
    private_key_path: &Path,
    options: &StorageOptions,
) -> anyhow::Result<()> {
    let storage = if options.password.is_some() {
        KeyStorage::with_encryption()
    } else {
        KeyStorage::new()
    };

    println!("{}", "Saving key files...".cyan());

    storage
        .save_keypair(keypair, public_key_path, private_key_path, options)
        .map_err(|e| anyhow::anyhow!("Failed to save keys: {}", e))?;

    Ok(())
}

/// Display success messages and results
fn display_results(
    public_key_path: &Path,
    private_key_path: &Path,
    password: Option<String>,
    show_public: bool,
    keypair: &KeyPair,
) -> anyhow::Result<()> {
    println!("{}", "✓ Key pair saved successfully".green());
    println!("  {} {}", "Public key:".bold(), public_key_path.display());
    println!("  {} {}", "Private key:".bold(), private_key_path.display());

    display_encryption_status(password.is_some());

    if show_public {
        display_public_key(keypair);
    }

    println!(
        "\n{}",
        "Key generation completed successfully!".green().bold()
    );

    Ok(())
}

/// Display encryption status message
fn display_encryption_status(has_password: bool) {
    if has_password {
        println!(
            "  {} {}",
            "Private key encryption:".bold(),
            "Enabled".green()
        );
    } else {
        println!(
            "  {} {}",
            "Private key encryption:".bold(),
            "Disabled".yellow()
        );
        println!(
            "  {} Consider using a password for additional security",
            "Tip:".yellow().bold()
        );
    }
}

/// Display the public key if requested
fn display_public_key(keypair: &KeyPair) {
    match keypair.public_key().to_pem() {
        Ok(pem) => {
            println!("\n{}", "Public Key:".bold().underline());
            println!("{}", pem);
        }
        Err(e) => {
            log::warn!("Could not display public key: {}", e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn test_parse_key_size() {
        assert!(matches!(parse_key_size("2048"), Ok(RsaKeySize::Rsa2048)));
        assert!(matches!(parse_key_size("3072"), Ok(RsaKeySize::Rsa3072)));
        assert!(matches!(parse_key_size("4096"), Ok(RsaKeySize::Rsa4096)));
        assert!(parse_key_size("1024").is_err());
    }

    #[test]
    fn test_default_keygen_selects_v2() {
        #[derive(Parser)]
        struct TestCli {
            #[command(flatten)]
            keygen: KeygenCommand,
        }

        let cli = TestCli::parse_from(["test"]);
        assert_eq!(cli.keygen.key_size, None);
        assert_eq!(cli.keygen.suite, None);
        assert!(!cli.keygen.legacy_rsa);
    }

    #[test]
    fn test_base64_flag() {
        #[derive(Parser)]
        struct TestCli {
            #[command(flatten)]
            keygen: KeygenCommand,
        }

        // Test without base64 flag
        let cli = TestCli::parse_from(["test"]);
        assert!(!cli.keygen.base64);

        // Test with base64 flag
        let cli = TestCli::parse_from(["test", "--base64"]);
        assert!(cli.keygen.base64);
    }

    #[cfg(windows)]
    fn expected_current_acl_ace_count() -> u32 {
        use windows_sys::Win32::Security::{TOKEN_USER, WinLocalSystemSid};

        let user = current_user_sid_buffer();
        // SAFETY: GetTokenInformation filled the aligned TOKEN_USER buffer.
        let user_sid = unsafe { (*(user.as_ptr() as *const TOKEN_USER)).User.Sid };
        assert!(!user_sid.is_null());
        let system = well_known_sid(WinLocalSystemSid);
        // SAFETY: Both SID buffers remain live and contain valid SIDs.
        if unsafe {
            windows_sys::Win32::Security::EqualSid(user_sid, system.as_ptr().cast_mut().cast())
        } != 0
        {
            1
        } else {
            2
        }
    }

    #[cfg(windows)]
    fn current_user_sid_buffer() -> Vec<usize> {
        use std::mem::size_of;
        use std::ptr::null_mut;
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Security::{
            GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        struct Token(HANDLE);
        impl Drop for Token {
            fn drop(&mut self) {
                // SAFETY: OpenProcessToken returned this owned handle.
                unsafe { CloseHandle(self.0) };
            }
        }

        let mut handle = null_mut();
        // SAFETY: The process pseudo-handle is valid and handle is writable.
        assert_ne!(
            unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) },
            0
        );
        let token = Token(handle);
        let mut bytes = 0u32;
        // SAFETY: This call obtains the required TOKEN_USER buffer size.
        unsafe { GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut bytes) };
        assert!((bytes as usize) >= size_of::<TOKEN_USER>());
        let mut user = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
        // SAFETY: The aligned buffer has at least bytes writable bytes.
        assert_ne!(
            unsafe {
                GetTokenInformation(
                    token.0,
                    TokenUser,
                    user.as_mut_ptr().cast(),
                    bytes,
                    &mut bytes,
                )
            },
            0
        );
        user
    }

    #[cfg(windows)]
    fn well_known_sid(kind: windows_sys::Win32::Security::WELL_KNOWN_SID_TYPE) -> Vec<usize> {
        use std::mem::size_of;
        use std::ptr::null_mut;
        use windows_sys::Win32::Security::{CreateWellKnownSid, SECURITY_MAX_SID_SIZE};

        let mut sid = vec![0usize; (SECURITY_MAX_SID_SIZE as usize).div_ceil(size_of::<usize>())];
        let mut bytes = SECURITY_MAX_SID_SIZE;
        // SAFETY: The aligned buffer has SECURITY_MAX_SID_SIZE writable bytes.
        assert_ne!(
            unsafe { CreateWellKnownSid(kind, null_mut(), sid.as_mut_ptr().cast(), &mut bytes) },
            0
        );
        sid
    }

    #[cfg(windows)]
    struct Descriptor(*mut std::ffi::c_void);

    #[cfg(windows)]
    impl Drop for Descriptor {
        fn drop(&mut self) {
            // SAFETY: GetSecurityInfo allocates this descriptor with LocalAlloc.
            unsafe { windows_sys::Win32::Foundation::LocalFree(self.0) };
        }
    }

    #[cfg(windows)]
    struct AclSnapshot {
        control: u16,
        ace_count: u32,
        bytes: Vec<u8>,
    }

    #[cfg(windows)]
    fn private_key_file_on_inherited_users_directory() -> (tempfile::TempDir, std::fs::File) {
        let directory = tempfile::tempdir().unwrap();
        let grant = std::process::Command::new("icacls")
            .arg(directory.path())
            .args(["/grant", "*S-1-5-32-545:(OI)(CI)R"])
            .output()
            .unwrap();
        assert!(
            grant.status.success(),
            "icacls failed: {}",
            String::from_utf8_lossy(&grant.stderr)
        );
        let path = directory.path().join("recipient.fek");
        write_private_bytes_securely(&path, b"private test bytes").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"private test bytes");
        (directory, std::fs::File::open(&path).unwrap())
    }

    #[cfg(windows)]
    fn read_file_descriptor(
        file: &std::fs::File,
    ) -> (Descriptor, *mut windows_sys::Win32::Security::ACL) {
        use std::os::windows::io::AsRawHandle;
        use std::ptr::null_mut;
        use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
        use windows_sys::Win32::Security::{ACL, DACL_SECURITY_INFORMATION};

        let mut dacl: *mut ACL = null_mut();
        let mut descriptor = null_mut();
        // SAFETY: The file handle is valid and output pointers are writable.
        let status = unsafe {
            GetSecurityInfo(
                file.as_raw_handle().cast(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut descriptor,
            )
        };
        let owner = Descriptor(descriptor);
        assert_eq!(status, 0);
        assert!(!owner.0.is_null() && !dacl.is_null());
        (owner, dacl)
    }

    #[cfg(windows)]
    fn descriptor_control(descriptor: &Descriptor) -> u16 {
        use windows_sys::Win32::Security::{GetSecurityDescriptorControl, SE_SELF_RELATIVE};
        let mut control = 0u16;
        let mut revision = 0u32;
        // SAFETY: GetSecurityInfo returned this live descriptor.
        assert_ne!(
            unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) },
            0
        );
        assert_ne!(control & SE_SELF_RELATIVE, 0);
        control
    }

    #[cfg(windows)]
    fn acl_information(
        dacl: *mut windows_sys::Win32::Security::ACL,
    ) -> windows_sys::Win32::Security::ACL_SIZE_INFORMATION {
        use std::mem::size_of;
        use windows_sys::Win32::Security::{
            ACL_SIZE_INFORMATION, AclSizeInformation, GetAclInformation,
        };
        let mut info = ACL_SIZE_INFORMATION::default();
        // SAFETY: dacl points into the live descriptor and info is writable.
        assert_ne!(
            unsafe {
                GetAclInformation(
                    dacl,
                    (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                    size_of::<ACL_SIZE_INFORMATION>() as u32,
                    AclSizeInformation,
                )
            },
            0
        );
        info
    }

    #[cfg(windows)]
    fn copy_acl_bytes(
        descriptor: &Descriptor,
        dacl: *mut windows_sys::Win32::Security::ACL,
        info: &windows_sys::Win32::Security::ACL_SIZE_INFORMATION,
    ) -> Vec<u8> {
        use std::mem::size_of;
        use windows_sys::Win32::Security::{ACL, GetSecurityDescriptorLength};
        // SAFETY: The self-relative descriptor is live and validated by read_acl_snapshot.
        let descriptor_len = unsafe { GetSecurityDescriptorLength(descriptor.0) } as usize;
        let descriptor_start = descriptor.0 as usize;
        let acl_start = dacl as usize;
        let descriptor_end = descriptor_start.checked_add(descriptor_len).unwrap();
        let acl_len = info.AclBytesInUse as usize;
        let acl_end = acl_start.checked_add(acl_len).unwrap();
        assert!(acl_len >= size_of::<ACL>());
        assert!(acl_start >= descriptor_start && acl_end <= descriptor_end);
        // SAFETY: The complete ACL header is in the validated descriptor range.
        assert!(acl_len <= unsafe { (*dacl).AclSize as usize });
        // SAFETY: The used ACL bytes lie inside the live descriptor allocation.
        unsafe { std::slice::from_raw_parts(dacl.cast::<u8>(), acl_len).to_vec() }
    }

    #[cfg(windows)]
    fn read_acl_snapshot(file: &std::fs::File) -> AclSnapshot {
        use windows_sys::Win32::Security::{IsValidAcl, IsValidSecurityDescriptor};
        let (descriptor, dacl) = read_file_descriptor(file);
        let control = descriptor_control(&descriptor);
        // SAFETY: Both pointers came from the live GetSecurityInfo descriptor.
        assert_ne!(unsafe { IsValidSecurityDescriptor(descriptor.0) }, 0);
        assert_ne!(unsafe { IsValidAcl(dacl) }, 0);
        let info = acl_information(dacl);
        let bytes = copy_acl_bytes(&descriptor, dacl, &info);
        AclSnapshot {
            control,
            ace_count: info.AceCount,
            bytes,
        }
    }

    #[cfg(windows)]
    fn private_acl_sids(snapshot: &AclSnapshot) -> Vec<&[u8]> {
        use std::mem::size_of;
        use windows_sys::Win32::Security::ACL;
        use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;
        let mut offset = size_of::<ACL>();
        let mut sids = Vec::new();
        for _ in 0..snapshot.ace_count {
            let header = snapshot
                .bytes
                .get(offset..offset.checked_add(4).unwrap())
                .unwrap();
            let ace_len = usize::from(u16::from_le_bytes([header[2], header[3]]));
            let sid = checked_private_ace_sid(&snapshot.bytes, offset, FILE_ALL_ACCESS)
                .expect("private ACL contains a malformed access-allowed ACE");
            sids.push(sid);
            offset = offset.checked_add(ace_len).unwrap();
        }
        assert_eq!(offset, snapshot.bytes.len());
        sids
    }

    #[cfg(windows)]
    #[test]
    fn v2_private_key_acl_excludes_inherited_users_read() {
        use windows_sys::Win32::Security::SE_DACL_PROTECTED;
        // S-1-5-32-545 (BUILTIN\Users), encoded as a Windows SID.
        const BUILTIN_USERS_SID: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x21, 0x02, 0, 0];
        let (_directory, file) = private_key_file_on_inherited_users_directory();
        let snapshot = read_acl_snapshot(&file);
        assert_ne!(
            snapshot.control & SE_DACL_PROTECTED,
            0,
            "private file inherited its parent ACL"
        );
        // The user and SYSTEM are the same principal when this test runs as LocalSystem.
        assert_eq!(snapshot.ace_count, expected_current_acl_ace_count());
        for sid_bytes in private_acl_sids(&snapshot) {
            assert_ne!(
                sid_bytes, BUILTIN_USERS_SID,
                "private ACL grants BUILTIN Users"
            );
        }
    }

    #[cfg(windows)]
    fn checked_private_ace_sid(acl: &[u8], offset: usize, expected_mask: u32) -> Option<&[u8]> {
        let header = acl.get(offset..offset.checked_add(4)?)?;
        let ace_len = usize::from(u16::from_le_bytes([header[2], header[3]]));
        let ace = acl.get(offset..offset.checked_add(ace_len)?)?;
        if ace.len() < 16
            || ace[0] != 0 // ACCESS_ALLOWED_ACE_TYPE
            || ace[1] != 0 // Private ACLs must not contain inherited ACEs.
            || u32::from_le_bytes(ace[4..8].try_into().ok()?) != expected_mask
        {
            return None;
        }
        let sid = &ace[8..];
        let subauthorities = usize::from(sid[1]);
        if sid[0] != 1 || subauthorities > 15 || sid.len() != 8 + 4 * subauthorities {
            return None;
        }
        Some(sid)
    }

    #[cfg(windows)]
    #[test]
    fn private_ace_parser_rejects_truncated_sid() {
        let mask = windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;
        let mut acl = vec![0u8; 8];
        let mut ace = [0u8; 20];
        ace[2..4].copy_from_slice(&20u16.to_le_bytes());
        ace[4..8].copy_from_slice(&mask.to_le_bytes());
        ace[8..].copy_from_slice(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
        acl.extend_from_slice(&ace);
        assert_eq!(checked_private_ace_sid(&acl, 8, mask), Some(&ace[8..]));
        assert_eq!(checked_private_ace_sid(&acl[..27], 8, mask), None);
        acl[10..12].copy_from_slice(&24u16.to_le_bytes());
        assert_eq!(checked_private_ace_sid(&acl, 8, mask), None);
    }
}
