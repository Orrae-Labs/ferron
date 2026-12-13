use std::fs;
use std::path::PathBuf;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

pub struct LocalTlsCache {
    path: PathBuf,
}

impl LocalTlsCache {
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        if !path.exists() {
            fs::create_dir_all(&path).ok();
        }
        Self { path }
    }

    #[must_use]
    pub fn get_ca_cert(&self) -> Option<String> {
        fs::read_to_string(self.path.join("ca.crt")).ok()
    }

    #[must_use]
    pub fn get_ca_key(&self) -> Option<String> {
        fs::read_to_string(self.path.join("ca.key")).ok()
    }

    /// # Errors
    ///
    /// Returns an error when either file cannot be written.
    pub fn save_ca(&self, cert: &str, key: &str) -> std::io::Result<()> {
        fs::write(self.path.join("ca.crt"), cert)?;

        write_private_key(&self.path.join("ca.key"), key)
    }

    #[must_use]
    pub fn get_leaf_cert(&self, san_hash: &str) -> Option<String> {
        fs::read_to_string(self.path.join(format!("{san_hash}.crt"))).ok()
    }

    #[must_use]
    pub fn get_leaf_key(&self, san_hash: &str) -> Option<String> {
        fs::read_to_string(self.path.join(format!("{san_hash}.key"))).ok()
    }

    /// # Errors
    ///
    /// Returns an error when either file cannot be written.
    pub fn save_leaf(&self, san_hash: &str, cert: &str, key: &str) -> std::io::Result<()> {
        fs::write(self.path.join(format!("{san_hash}.crt")), cert)?;

        write_private_key(&self.path.join(format!("{san_hash}.key")), key)
    }

    #[must_use]
    pub fn ca_path(&self) -> PathBuf {
        self.path.join("ca.crt")
    }
}

/// Writes a private key, created with mode 0o600 on Unix.
fn write_private_key(key_path: &std::path::Path, key: &str) -> std::io::Result<()> {
    let mut open_options = std::fs::OpenOptions::new();
    open_options.write(true).create(true).truncate(true);

    #[cfg(unix)]
    open_options.mode(0o600);

    let mut file = open_options.open(key_path)?;
    std::io::Write::write_all(&mut file, key.as_bytes())
}
