#![forbid(unsafe_code)]

#[cfg(feature = "fips")]
mod password_auth_fips;

use clap::Parser;
#[cfg(feature = "fips")]
use password_auth_fips::generate_hash as hash_password;
use rpassword::prompt_password;
use std::process;

/// A password tool for Ferron
#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    /// Read passwords from stdin (one password per line) instead of prompting the user.
    #[arg(short, long)]
    stdin: bool,
}

/// Hash `password` with the default (non-FIPS) algorithm.
#[cfg(not(feature = "fips"))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "matches the fallible FIPS `generate_hash`, so `main` handles both builds the same way"
)]
fn hash_password(password: String) -> std::io::Result<String> {
    Ok(password_auth::generate_hash(password))
}

fn main() {
    let args = Args::parse();
    if args.stdin {
        for password in std::io::stdin().lines() {
            match hash_password(password.unwrap_or_default()) {
                Ok(hash) => println!("{hash}"),
                Err(e) => {
                    eprintln!("Error hashing password: {e}");
                    process::exit(1);
                }
            }
        }
        return;
    }

    let password = match prompt_password("Password: ") {
        Ok(pass) => pass,
        Err(e) => {
            eprintln!("Error reading password: {e}");
            process::exit(1);
        }
    };
    let password2 = match prompt_password("Confirm password: ") {
        Ok(pass) => pass,
        Err(e) => {
            eprintln!("Error reading password confirmation: {e}");
            process::exit(1);
        }
    };

    if password != password2 {
        eprintln!("Passwords don't match!");
        process::exit(1);
    }

    let password_hash = match hash_password(password) {
        Ok(hash) => hash,
        Err(e) => {
            eprintln!("Error hashing password: {e}");
            process::exit(1);
        }
    };

    println!("The generated password hash: {password_hash}");
    println!(
        "Refer to the Ferron configuration documentation for information on how to configure the users with passwords"
    );
}
