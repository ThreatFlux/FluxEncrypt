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
    let suite = if cmd.interactive {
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
        suites[selection]
    } else {
        cmd.suite.unwrap_or_default()
    };
    create_output_directory(&cmd.output_dir)?;
    let public_path = cmd.output_dir.join(format!("{}.pub", cmd.name));
    let private_path = cmd.output_dir.join(format!("{}.fek", cmd.name));
    check_existing_files(&public_path, &private_path, cmd.force)?;

    let pair = RecipientKeyPair::generate(suite)?;
    let public_bytes = pair.public_key().to_bytes();
    let private_bytes = Zeroizing::new(pair.private_key().to_bytes());
    if cmd.base64 {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        std::fs::write(&public_path, STANDARD.encode(&public_bytes))?;
        let encoded = Zeroizing::new(STANDARD.encode(&*private_bytes));
        write_private_bytes_securely(&private_path, encoded.as_bytes())?;
    } else {
        std::fs::write(&public_path, &public_bytes)?;
        write_private_bytes_securely(&private_path, &private_bytes)?;
    }
    println!("Generated {} recipient keys", suite.name());
    println!("  Public key: {}", public_path.display());
    println!("  Private key: {}", private_path.display());
    if cmd.show_public {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        println!("{}", STANDARD.encode(public_bytes));
    }
    Ok(())
}

fn write_private_bytes_securely(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write as _;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    #[cfg(windows)]
    let mut temporary = create_secure_private_temp(parent)?;
    #[cfg(not(windows))]
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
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

/// Number of distinct principals to grant access to a private-key file.
///
/// # Safety
/// Both pointers must refer to valid SIDs that remain live for this call.
#[cfg(windows)]
unsafe fn private_acl_ace_count(
    user_sid: windows_sys::Win32::Security::PSID,
    system_sid: windows_sys::Win32::Security::PSID,
) -> u32 {
    // SAFETY: The caller guarantees both SIDs are valid for this comparison.
    if unsafe { windows_sys::Win32::Security::EqualSid(user_sid, system_sid) } != 0 {
        1
    } else {
        2
    }
}

/// Create the private-key file with a protected DACL at the same instant that
/// the file is opened. Tightening a broadly readable temporary file afterward
/// would leave a window for another user to retain an already-open read handle.
#[cfg(windows)]
fn create_secure_private_temp(parent: &Path) -> std::io::Result<tempfile::NamedTempFile> {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle},
    };
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        EXPLICIT_ACCESS_W, GetSecurityInfo, NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, SET_ACCESS,
        SetEntriesInAclW, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACL, ACL_SIZE_INFORMATION, AclSizeInformation, CreateWellKnownSid,
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation,
        GetSecurityDescriptorControl, GetTokenInformation, InitializeSecurityDescriptor,
        NO_INHERITANCE, PSID, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
        SECURITY_MAX_SID_SIZE, SetSecurityDescriptorControl, SetSecurityDescriptorDacl,
        TOKEN_QUERY, TOKEN_USER, TokenUser, WinLocalSystemSid,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CREATE_NEW, CreateFileW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    struct Token(HANDLE);
    impl Drop for Token {
        fn drop(&mut self) {
            // SAFETY: OpenProcessToken returned this owned handle.
            unsafe { CloseHandle(self.0) };
        }
    }
    struct LocalAcl(*mut ACL);
    impl Drop for LocalAcl {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: SetEntriesInAclW allocates the ACL with LocalAlloc.
                unsafe { LocalFree(self.0.cast()) };
            }
        }
    }

    let mut token_handle = null_mut();
    // SAFETY: The process pseudo-handle is valid and token_handle is writable.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_handle) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let token = Token(token_handle);
    let mut token_bytes = 0u32;
    // SAFETY: This first call asks Windows for the required TOKEN_USER size.
    unsafe { GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut token_bytes) };
    if (token_bytes as usize) < size_of::<TOKEN_USER>() {
        return Err(std::io::Error::last_os_error());
    }
    // A usize buffer has the alignment required by TOKEN_USER and its SID.
    let words = (token_bytes as usize).div_ceil(size_of::<usize>());
    let mut user_buffer = vec![0usize; words];
    // SAFETY: The aligned buffer is at least token_bytes long and lives until
    // after SetEntriesInAclW has consumed the SID pointer inside it.
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            user_buffer.as_mut_ptr().cast::<c_void>(),
            token_bytes,
            &mut token_bytes,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: The successful call populated a TOKEN_USER at this aligned start.
    let user_sid = unsafe { (*(user_buffer.as_ptr() as *const TOKEN_USER)).User.Sid };
    if user_sid.is_null() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "No token user SID",
        ));
    }

    let mut system_sid = [0usize; (SECURITY_MAX_SID_SIZE as usize).div_ceil(size_of::<usize>())];
    let mut system_sid_len = SECURITY_MAX_SID_SIZE;
    // SAFETY: The aligned fixed buffer is SECURITY_MAX_SID_SIZE bytes long.
    if unsafe {
        CreateWellKnownSid(
            WinLocalSystemSid,
            null_mut(),
            system_sid.as_mut_ptr().cast::<c_void>(),
            &mut system_sid_len,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }

    let system_sid_ptr = system_sid.as_mut_ptr().cast();
    // SAFETY: Both SID buffers remain live through ACL creation and validation.
    let expected_ace_count = unsafe { private_acl_ace_count(user_sid, system_sid_ptr) };
    let user_is_system = expected_ace_count == 1;

    fn full_access(sid: PSID) -> EXPLICIT_ACCESS_W {
        EXPLICIT_ACCESS_W {
            grfAccessPermissions: FILE_ALL_ACCESS,
            grfAccessMode: SET_ACCESS,
            grfInheritance: NO_INHERITANCE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_USER,
                ptstrName: sid.cast(),
            },
        }
    }
    let entries = [full_access(user_sid), full_access(system_sid_ptr)];
    let mut acl_ptr = null_mut();
    // SAFETY: Both SID buffers outlive this call; old ACL is deliberately null
    // so inherited parent grants are not copied into the replacement ACL.
    let status =
        unsafe { SetEntriesInAclW(expected_ace_count, entries.as_ptr(), null(), &mut acl_ptr) };
    if status != 0 {
        return Err(std::io::Error::from_raw_os_error(status as i32));
    }
    let acl = LocalAcl(acl_ptr);
    let mut security_descriptor = SECURITY_DESCRIPTOR::default();
    // SAFETY: The descriptor is writable and remains live through CreateFileW.
    if unsafe {
        InitializeSecurityDescriptor(
            (&mut security_descriptor as *mut SECURITY_DESCRIPTOR).cast(),
            1,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: The ACL remains live until after CreateFileW has copied the SD.
    if unsafe {
        SetSecurityDescriptorDacl(
            (&mut security_descriptor as *mut SECURITY_DESCRIPTOR).cast(),
            1,
            acl.0,
            0,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: Disable inherited ACEs as part of the initial file descriptor.
    if unsafe {
        SetSecurityDescriptorControl(
            (&mut security_descriptor as *mut SECURITY_DESCRIPTOR).cast(),
            SE_DACL_PROTECTED,
            SE_DACL_PROTECTED,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: (&mut security_descriptor as *mut SECURITY_DESCRIPTOR).cast(),
        bInheritHandle: 0,
    };

    // Use tempfile's unpredictable name, remove its empty probe, then create
    // the real file atomically with the protected descriptor. CREATE_NEW fails
    // closed if another process wins the name between these two operations.
    let probe = tempfile::NamedTempFile::new_in(parent)?;
    let candidate = probe.path().to_path_buf();
    probe.close()?;
    let wide: Vec<u16> = candidate.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: All pointers remain live for the call; CREATE_NEW never opens an
    // existing file, and the DACL is installed at file creation.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_ALL_ACCESS,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if handle == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: CreateFileW returned a new owned file handle.
    let file = unsafe { std::fs::File::from_raw_handle(handle.cast()) };
    let temp_path = match tempfile::TempPath::try_from_path(&candidate) {
        Ok(path) => path,
        Err(error) => {
            drop(file);
            let _ = std::fs::remove_file(candidate);
            return Err(error);
        }
    };
    let temp = tempfile::NamedTempFile::from_parts(file, temp_path);

    // Confirm that this filesystem actually stored the intended DACL before
    // any secret is written; failure drops and removes the empty temp file.
    let mut dacl: *mut ACL = null_mut();
    let mut descriptor: *mut c_void = null_mut();
    // SAFETY: The newly created file handle is valid and out-pointers writable.
    let status = unsafe {
        GetSecurityInfo(
            temp.as_file().as_raw_handle().cast(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(std::io::Error::from_raw_os_error(status as i32));
    }
    struct Descriptor(*mut c_void);
    impl Drop for Descriptor {
        fn drop(&mut self) {
            // SAFETY: GetSecurityInfo allocated this descriptor with LocalAlloc.
            unsafe { LocalFree(self.0) };
        }
    }
    let _descriptor = Descriptor(descriptor);
    let invalid_acl = || {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "Private key file ACL is not restricted",
        )
    };
    if dacl.is_null() || descriptor.is_null() {
        return Err(invalid_acl());
    }
    let mut control = 0u16;
    let mut revision = 0u32;
    // SAFETY: descriptor is live and was populated by GetSecurityInfo.
    if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    if control & SE_DACL_PROTECTED == 0 {
        return Err(invalid_acl());
    }
    let mut acl_info = ACL_SIZE_INFORMATION::default();
    // SAFETY: dacl points into the live descriptor and acl_info is writable.
    if unsafe {
        GetAclInformation(
            dacl,
            (&mut acl_info as *mut ACL_SIZE_INFORMATION).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    if acl_info.AceCount != expected_ace_count {
        return Err(invalid_acl());
    }
    let mut saw_user = false;
    let mut saw_system = false;
    for index in 0..acl_info.AceCount {
        let mut ace = null_mut();
        // SAFETY: index is below the ACL's reported ACE count.
        if unsafe { GetAce(dacl, index, &mut ace) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: The ACL was built with ACCESS_ALLOWED_ACE entries above.
        let allowed = unsafe { &*(ace as *const ACCESS_ALLOWED_ACE) };
        if allowed.Header.AceType != 0
            || allowed.Header.AceFlags != 0
            || allowed.Mask != FILE_ALL_ACCESS
        {
            return Err(invalid_acl());
        }
        let sid = (&allowed.SidStart as *const u32)
            .cast_mut()
            .cast::<c_void>();
        // SAFETY: Both SIDs remain live for the duration of this check.
        if unsafe { EqualSid(sid, user_sid) } != 0 {
            saw_user = true;
            if user_is_system {
                saw_system = true;
            }
        } else if unsafe { EqualSid(sid, system_sid_ptr) } != 0 {
            saw_system = true;
        } else {
            return Err(invalid_acl());
        }
    }
    if !saw_user || !saw_system {
        return Err(invalid_acl());
    }
    Ok(temp)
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
        use std::mem::size_of;
        use std::ptr::null_mut;
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Security::{
            CreateWellKnownSid, GetTokenInformation, SECURITY_MAX_SID_SIZE, TOKEN_QUERY,
            TOKEN_USER, TokenUser, WinLocalSystemSid,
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
        // SAFETY: Successful GetTokenInformation populated TOKEN_USER at this aligned start.
        let user_sid = unsafe { (*(user.as_ptr() as *const TOKEN_USER)).User.Sid };
        assert!(!user_sid.is_null());

        let mut system = [0usize; (SECURITY_MAX_SID_SIZE as usize).div_ceil(size_of::<usize>())];
        let mut system_bytes = SECURITY_MAX_SID_SIZE;
        // SAFETY: The aligned buffer has SECURITY_MAX_SID_SIZE writable bytes.
        assert_ne!(
            unsafe {
                CreateWellKnownSid(
                    WinLocalSystemSid,
                    null_mut(),
                    system.as_mut_ptr().cast(),
                    &mut system_bytes,
                )
            },
            0
        );
        // SAFETY: Both SID buffers are valid and remain live through this comparison.
        unsafe { private_acl_ace_count(user_sid, system.as_mut_ptr().cast()) }
    }

    #[cfg(windows)]
    #[test]
    fn v2_private_key_acl_coalesces_equal_sids() {
        use std::mem::size_of;
        use std::ptr::null_mut;
        use windows_sys::Win32::Security::{
            CreateWellKnownSid, SECURITY_MAX_SID_SIZE, WELL_KNOWN_SID_TYPE, WinBuiltinUsersSid,
            WinLocalSystemSid,
        };

        fn well_known_sid(kind: WELL_KNOWN_SID_TYPE) -> Vec<usize> {
            let mut sid =
                vec![0usize; (SECURITY_MAX_SID_SIZE as usize).div_ceil(size_of::<usize>())];
            let mut bytes = SECURITY_MAX_SID_SIZE;
            // SAFETY: The aligned buffer has SECURITY_MAX_SID_SIZE writable bytes.
            assert_ne!(
                unsafe {
                    CreateWellKnownSid(kind, null_mut(), sid.as_mut_ptr().cast(), &mut bytes)
                },
                0
            );
            sid
        }

        let system = well_known_sid(WinLocalSystemSid);
        let equivalent_system = well_known_sid(WinLocalSystemSid);
        let users = well_known_sid(WinBuiltinUsersSid);
        // SAFETY: These buffers hold valid SIDs and remain live for both calls.
        assert_eq!(
            unsafe {
                private_acl_ace_count(
                    system.as_ptr().cast_mut().cast(),
                    equivalent_system.as_ptr().cast_mut().cast(),
                )
            },
            1
        );
        // SAFETY: These buffers hold valid SIDs and remain live for both calls.
        assert_eq!(
            unsafe {
                private_acl_ace_count(
                    users.as_ptr().cast_mut().cast(),
                    system.as_ptr().cast_mut().cast(),
                )
            },
            2
        );
    }

    #[cfg(windows)]
    #[test]
    fn v2_private_key_acl_excludes_inherited_users_read() {
        use std::ffi::c_void;
        use std::mem::size_of;
        use std::os::windows::io::AsRawHandle;
        use std::ptr::null_mut;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
        use windows_sys::Win32::Security::{
            ACCESS_ALLOWED_ACE, ACL, ACL_SIZE_INFORMATION, AclSizeInformation, CreateWellKnownSid,
            DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation,
            GetSecurityDescriptorControl, SE_DACL_PROTECTED, SECURITY_MAX_SID_SIZE,
            WinBuiltinUsersSid,
        };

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

        let file = std::fs::File::open(&path).unwrap();
        let mut dacl: *mut ACL = null_mut();
        let mut descriptor: *mut c_void = null_mut();
        // SAFETY: The file handle is valid; Windows allocates descriptor and
        // points dacl into it. Both remain live through the assertions below.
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
        assert_eq!(status, 0);
        struct Descriptor(*mut c_void);
        impl Drop for Descriptor {
            fn drop(&mut self) {
                // SAFETY: GetSecurityInfo allocated this with LocalAlloc.
                unsafe { LocalFree(self.0) };
            }
        }
        let _descriptor = Descriptor(descriptor);
        assert!(!dacl.is_null());

        let mut control = 0u16;
        let mut revision = 0u32;
        // SAFETY: descriptor is a valid security descriptor returned above.
        assert_ne!(
            unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) },
            0
        );
        assert_ne!(
            control & SE_DACL_PROTECTED,
            0,
            "private file inherited its parent ACL"
        );

        let mut info = ACL_SIZE_INFORMATION::default();
        // SAFETY: dacl points inside the live descriptor and info is writable.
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
        // The user and SYSTEM are the same principal when this test runs as
        // LocalSystem, so the protected DACL correctly contains one ACE.
        assert_eq!(
            info.AceCount,
            expected_current_acl_ace_count(),
            "private file must grant only user and SYSTEM"
        );

        let mut users_sid = [0usize; (SECURITY_MAX_SID_SIZE as usize).div_ceil(size_of::<usize>())];
        let mut users_sid_len = SECURITY_MAX_SID_SIZE;
        // SAFETY: This aligned buffer has SECURITY_MAX_SID_SIZE bytes.
        assert_ne!(
            unsafe {
                CreateWellKnownSid(
                    WinBuiltinUsersSid,
                    null_mut(),
                    users_sid.as_mut_ptr().cast(),
                    &mut users_sid_len,
                )
            },
            0
        );
        for index in 0..info.AceCount {
            let mut ace = null_mut();
            // SAFETY: index is within the ACL's reported ACE count.
            assert_ne!(unsafe { GetAce(dacl, index, &mut ace) }, 0);
            // SAFETY: The protected ACL was built from ACCESS_ALLOWED_ACE entries.
            let allowed = unsafe { &*(ace as *const ACCESS_ALLOWED_ACE) };
            assert_eq!(allowed.Header.AceType, 0); // ACCESS_ALLOWED_ACE_TYPE
            let sid = (&allowed.SidStart as *const u32)
                .cast_mut()
                .cast::<c_void>();
            // SAFETY: The ACE's SidStart contains a valid SID, and users_sid
            // was initialized by CreateWellKnownSid above.
            assert_eq!(unsafe { EqualSid(sid, users_sid.as_mut_ptr().cast()) }, 0);
        }
    }
}
