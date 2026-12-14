//! Optional components. Only the embedded catalog can select an archive or its digest.
use crate::{
    network::{Client, Purpose, RequestError, Transport, Trigger},
    storage::Settings,
};
pub use bydlo_core::config_import::Engine;
use bydlo_core::generate;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Cursor, Read},
    path::{Path, PathBuf},
};
use thiserror::Error;

const LOCK: &str = include_str!("../../../components/components.lock.json");
const MAX_EXPANDED: u64 = 512 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum Error {
    #[error("component unavailable on this platform")]
    Unsupported,
    #[error("component is not installed")]
    Missing,
    #[error("archive size or SHA-256 mismatch")]
    Integrity,
    #[error("invalid component archive")]
    Archive,
    #[error("component storage unavailable")]
    Storage(#[from] io::Error),
    #[error(transparent)]
    Download(#[from] RequestError),
}

#[derive(Debug, Deserialize)]
struct Release {
    license: String,
    assets: BTreeMap<String, Asset>,
}
#[derive(Debug, Deserialize)]
struct Asset {
    url: String,
    size: u64,
    sha256: String,
}

#[derive(Debug)]
pub struct Component {
    engine: Engine,
    version: String,
    license: String,
    asset: Asset,
    platform: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Binary {
    Managed(PathBuf),
    /// Explicit user selection. No archive integrity claim.
    Custom(PathBuf),
}
impl Binary {
    pub fn path(&self) -> &Path {
        match self {
            Self::Managed(p) | Self::Custom(p) => p,
        }
    }
}

impl Component {
    pub fn current(engine: Engine) -> Result<Self, Error> {
        Self::for_target(
            engine,
            format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        )
    }
    fn for_target(engine: Engine, platform: String) -> Result<Self, Error> {
        let mut catalog: BTreeMap<String, Release> =
            serde_json::from_str(LOCK).map_err(|_| Error::Unsupported)?;
        let mut release = catalog.remove(id(engine)).ok_or(Error::Unsupported)?;
        let asset = release.assets.remove(&platform).ok_or(Error::Unsupported)?;
        Ok(Self {
            engine,
            version: generate::schema(engine).map_err(|_| Error::Unsupported)?,
            license: release.license,
            asset,
            platform,
        })
    }
    pub fn engine(&self) -> Engine {
        self.engine
    }
    pub fn version(&self) -> &str {
        &self.version
    }
    pub fn license(&self) -> &str {
        &self.license
    }
    pub fn url(&self) -> &str {
        &self.asset.url
    }
    pub fn size(&self) -> u64 {
        self.asset.size
    }
    pub fn sha256(&self) -> &str {
        &self.asset.sha256
    }
    pub fn filename(&self) -> &str {
        self.url().rsplit('/').next().unwrap_or_default()
    }
    fn executable(&self) -> String {
        let suffix = if self.platform.starts_with("windows-") {
            ".exe"
        } else {
            ""
        };
        format!("{}{suffix}", id(self.engine))
    }
    fn directory(&self, data: &Path) -> Result<PathBuf, Error> {
        let mut path = data.to_owned();
        for segment in ["components", id(self.engine), self.sha256()] {
            path.push(segment);
            reject_link(&path)?;
        }
        Ok(path)
    }
    pub fn resolve(&self, data: &Path, custom: Option<&Path>) -> Result<Binary, Error> {
        let managed;
        let path = if let Some(path) = custom {
            path
        } else {
            managed = self.directory(data)?.join(self.executable());
            reject_link(&managed)?;
            &managed
        };
        if !path.is_file() {
            return Err(Error::Missing);
        }
        let path = path.canonicalize()?;
        Ok(if custom.is_some() {
            Binary::Custom(path)
        } else {
            Binary::Managed(path)
        })
    }
    /// Explicit install only. Network and offline inputs share the same verification.
    pub fn download<T: Transport>(
        &self,
        data: &Path,
        client: &mut Client<T>,
        settings: &Settings,
    ) -> Result<Binary, Error> {
        let bytes = client.request(Trigger::User(Purpose::Component), settings, self.url())?;
        self.install(data, bytes.expose())
    }
    pub fn install_offline(&self, data: &Path, bundle: &Path) -> Result<Binary, Error> {
        self.install_file(data, &bundle.join("components").join(self.filename()))
    }
    pub fn install_file(&self, data: &Path, path: &Path) -> Result<Binary, Error> {
        let file = File::open(path)?;
        let mut bytes = Vec::new();
        file.take(self.size() + 1).read_to_end(&mut bytes)?;
        self.install(data, &bytes)
    }
    fn install(&self, data: &Path, bytes: &[u8]) -> Result<Binary, Error> {
        if bytes.len() as u64 != self.size()
            || format!("{:x}", Sha256::digest(bytes)) != self.sha256()
        {
            return Err(Error::Integrity);
        }
        let _lock = crate::storage::writer_lock(data)?;
        let dest = self.directory(data)?;
        if dest.exists() {
            return self.resolve(data, None);
        }
        let parent = dest.parent().ok_or(Error::Unsupported)?;
        fs::create_dir_all(parent)?;
        let stage = tempfile::tempdir_in(parent)?;
        self.extract(stage.path(), bytes)?;
        // A digest change publishes a new directory without touching a running version.
        fs::rename(stage.path(), &dest)?;
        self.resolve(data, None)
    }
    /// Remove only BYDLO-managed releases of this engine. Custom paths are never used.
    pub fn remove(&self, data: &Path) -> Result<(), Error> {
        let _lock = crate::storage::writer_lock(data)?;
        let root = data.join("components").join(id(self.engine));
        reject_link(&data.join("components"))?;
        reject_link(&root)?;
        if !root.try_exists()? {
            return Ok(());
        }
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.len() == 64
                && name.bytes().all(|c| c.is_ascii_hexdigit())
                && entry.file_type()?.is_dir()
            {
                reject_link(&entry.path())?;
                fs::remove_dir_all(entry.path())?;
            }
        }
        Ok(())
    }
    fn extract(&self, dir: &Path, bytes: &[u8]) -> Result<(), Error> {
        let executable = self.executable();
        let prefix = match self.engine {
            Engine::SingBox => format!(
                "{}/",
                self.filename()
                    .trim_end_matches(".tar.gz")
                    .trim_end_matches(".zip")
            ),
            Engine::Xray => String::new(),
        };
        let mut budget = MAX_EXPANDED;
        // Never join an archive-supplied path. Ignore scripts and all unrecognized entries.
        let mut copy = |name: &[u8], regular: bool, reader: &mut dyn Read| -> Result<(), Error> {
            let Some(relative) = name.strip_prefix(prefix.as_bytes()) else {
                return Ok(());
            };
            let Some(file) = [
                executable.as_str(),
                "LICENSE",
                "libcronet.dll",
                "libcronet.so",
                "geoip.dat",
                "geosite.dat",
                "wintun.dll",
                "LICENSE-Wintun",
            ]
            .into_iter()
            .find(|f| f.as_bytes() == relative) else {
                return Ok(());
            };
            if !regular {
                return Err(Error::Archive);
            }
            let mut out = File::create_new(dir.join(file))?;
            let count = io::copy(&mut reader.take(budget + 1), &mut out)?;
            budget = budget.checked_sub(count).ok_or(Error::Archive)?;
            if count == 0 {
                return Err(Error::Archive);
            }
            #[cfg(unix)]
            if file == executable {
                use std::os::unix::fs::PermissionsExt;
                out.set_permissions(fs::Permissions::from_mode(0o700))?;
            }
            Ok(())
        };
        if self.filename().ends_with(".zip") {
            let mut zip = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| Error::Archive)?;
            for index in 0..zip.len() {
                let mut entry = zip.by_index(index).map_err(|_| Error::Archive)?;
                let name = entry.name_raw().to_vec();
                copy(&name, entry.is_file() && !entry.is_symlink(), &mut entry)?;
            }
        } else {
            let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(bytes).take(MAX_EXPANDED));
            for entry in tar.entries()? {
                let mut entry = entry?;
                let name = entry.path_bytes().into_owned();
                copy(&name, entry.header().entry_type().is_file(), &mut entry)?;
            }
        }
        if !dir.join(executable).is_file() {
            return Err(Error::Archive);
        }
        Ok(())
    }
}
fn reject_link(path: &Path) -> Result<(), Error> {
    let metadata = match path.symlink_metadata() {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(Error::Archive);
        } // FILE_ATTRIBUTE_REPARSE_POINT
    }
    if metadata.is_symlink() {
        return Err(Error::Archive);
    }
    Ok(())
}
fn id(engine: Engine) -> &'static str {
    match engine {
        Engine::SingBox => "sing-box",
        Engine::Xray => "xray",
    }
}

#[cfg(test)]
mod tests;
