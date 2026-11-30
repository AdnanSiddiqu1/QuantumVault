use fuser::{
    mount, Config, Errno, FileAttr, FileType, Filesystem,
    INodeNo, MountOption, ReplyAttr, ReplyEntry, Request,
    SessionACL,
};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;
use std::time::{Duration, SystemTime};

const ROOT_INODE: INodeNo = INodeNo(1);
const TTL: Duration = Duration::from_secs(1);

struct FilesystemConfig {
    storage_path: PathBuf,
    mount_path: PathBuf,
}

impl FilesystemConfig {
    fn new(storage_path: PathBuf, mount_path: PathBuf) -> Self {
        Self {
            storage_path,
            mount_path,
        }
    }

    fn validate(&self) -> Result<(), String> {
        fs::create_dir_all(&self.storage_path)
            .map_err(|error| format!("Failed to create storage directory: {error}"))?;

        if !self.storage_path.is_dir() {
            return Err("Storage path is not a directory".to_string());
        }

        fs::create_dir_all(&self.mount_path)
            .map_err(|error| format!("Failed to create mount directory: {error}"))?;

        if !self.mount_path.is_dir() {
            return Err("Mount path is not a directory".to_string());
        }

        Ok(())
    }
}

struct QuantumVaultFS {
    storage_path: PathBuf,
}

impl QuantumVaultFS {
    fn new(storage_path: PathBuf) -> Self {
        Self { storage_path }
    }

    fn root_attributes(&self) -> FileAttr {
        let now = SystemTime::now();

        FileAttr {
            ino: ROOT_INODE,
            size: 0,
            blocks: 0,
            atime: now,
            mtime: now,
            ctime: now,
            crtime: now,
            kind: FileType::Directory,
            perm: 0o700,
            nlink: 2,
            uid: unsafe { libc::getuid() },
            gid: unsafe { libc::getgid() },
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }
}

impl Filesystem for QuantumVaultFS {
    fn lookup(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &std::ffi::OsStr,
        reply: ReplyEntry,
    ) {
        if parent == ROOT_INODE && name == "." {
            reply.entry(&TTL, &self.root_attributes(), fuser::Generation(0));
        } else if parent == ROOT_INODE && name == ".." {
            reply.entry(&TTL, &self.root_attributes(), fuser::Generation(0));
        } else {
            reply.error(Errno::ENOENT);
        }
    }

    fn getattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: Option<fuser::FileHandle>,
        reply: ReplyAttr,
    ) {
        if ino == ROOT_INODE {
            reply.attr(&TTL, &self.root_attributes());
        } else {
            reply.error(Errno::ENOENT);
        }
    }
}

fn main() {
    println!("================================");
    println!("       QuantumVault v0.1");
    println!("   Secure Filesystem");
    println!("================================");

    let project_path = env::current_dir().unwrap_or_else(|error| {
        eprintln!("Failed to determine current directory: {error}");
        process::exit(1);
    });

    let storage_path = project_path.join("vault-storage");
    let mount_path = project_path.join("mountpoint");

    let config = FilesystemConfig::new(storage_path, mount_path);

    if let Err(error) = config.validate() {
        eprintln!("Initialization failed: {error}");
        process::exit(1);
    }

    println!("Storage directory: {:?}", config.storage_path);
    println!("Mount point: {:?}", config.mount_path);
    println!("Configuration validation: PASSED");
    println!("Starting QuantumVault FUSE filesystem...");

    let filesystem = QuantumVaultFS::new(config.storage_path);

    let mut mount_config = Config::default();
    mount_config.mount_options = vec![
        MountOption::FSName("QuantumVault".to_string()),
        MountOption::Subtype("quantumvault".to_string()),
    ];
    mount_config.acl = SessionACL::Owner;

    if let Err(error) = mount(filesystem, &config.mount_path, &mount_config) {
        eprintln!("FUSE mount failed: {error}");
        process::exit(1);
    }
}
