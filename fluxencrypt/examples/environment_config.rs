//! Environment secret lookup example. Never print private key material.

use fluxencrypt::env::EnvSecretProvider;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::init();

    println!("FluxEncrypt Environment Configuration Example");
    println!("============================================");

    let provider = EnvSecretProvider::with_prefix("FLUX");
    println!("Public key configured: {}", provider.has_var("PUBLIC_KEY"));
    println!(
        "Private key configured: {}",
        provider.has_var("PRIVATE_KEY")
    );

    Ok(())
}
