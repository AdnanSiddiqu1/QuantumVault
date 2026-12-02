mod crypto;
use fuser::{
    Config, Errno, FileAttr, FileHandle, FileType, Filesystem, INodeNo, MountOption, OpenFlags,
    Owner, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyEntry, ReplyOpen, ReplyWrite,
    Request, SessionACL, mount,
};
use std::collections::hash_map::DefaultHasher;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::hash::{Hash, Hasher};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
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
            .map_err(|e| format!("Storage directory error: {e}"))?;
        fs::create_dir_all(&self.mount_path).map_err(|e| format!("Mount directory error: {e}"))?;

        if !self.storage_path.is_dir() || !self.mount_path.is_dir() {
            return Err("Storage and mount paths must be directories".to_string());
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

    fn inode_for_name(name: &str) -> INodeNo {
        let mut hasher = DefaultHasher::new();
        name.hash(&mut hasher);
        INodeNo(hasher.finish().max(2))
    }

    fn safe_name(name: &std::ffi::OsStr) -> bool {
        let path = Path::new(name);
        matches!(path.components().next(), Some(Component::Normal(_)))
            && path.components().count() == 1
    }

    fn path_for_inode(&self, ino: INodeNo) -> std::io::Result<Option<PathBuf>> {
        for entry in fs::read_dir(&self.storage_path)? {
            let entry = entry?;

            if !entry.file_type()?.is_file() {
                continue;
            }

            if let Some(name) = entry.file_name().to_str() {
                if Self::inode_for_name(name) == ino {
                    return Ok(Some(entry.path()));
                }
            }
        }

        Ok(None)
    }

    fn file_attributes(ino: INodeNo, metadata: &fs::Metadata) -> FileAttr {
        let now = SystemTime::now();
        let size = metadata.len();

        FileAttr {
            ino,
            size,
            blocks: size.div_ceil(512),
            atime: metadata.accessed().unwrap_or(now),
            mtime: metadata.modified().unwrap_or(now),
            ctime: metadata.modified().unwrap_or(now),
            crtime: metadata.created().unwrap_or(now),
            kind: FileType::RegularFile,
            perm: 0o600,
            nlink: 1,
            uid: unsafe { libc::getuid() },
            gid: unsafe { libc::getgid() },
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }

    fn errno(error: &std::io::Error) -> Errno {
        match error.kind() {
            std::io::ErrorKind::NotFound => Errno::ENOENT,
            std::io::ErrorKind::PermissionDenied => Errno::EACCES,
            std::io::ErrorKind::AlreadyExists => Errno::EEXIST,
            std::io::ErrorKind::InvalidInput => Errno::EINVAL,
            _ => Errno::EIO,
        }
    }
}

impl Filesystem for QuantumVaultFS {
    fn lookup(&self, _req: &Request, parent: INodeNo, name: &std::ffi::OsStr, reply: ReplyEntry) {
        if parent != ROOT_INODE {
            reply.error(Errno::ENOENT);
            return;
        }

        if name == "." || name == ".." {
            reply.entry(&TTL, &self.root_attributes(), fuser::Generation(0));
            return;
        }

        if !Self::safe_name(name) {
            reply.error(Errno::EINVAL);
            return;
        }

        let name_str = match name.to_str() {
            Some(value) => value,
            None => {
                reply.error(Errno::EINVAL);
                return;
            }
        };

        match fs::metadata(self.storage_path.join(name)) {
            Ok(metadata) if metadata.is_file() => {
                let ino = Self::inode_for_name(name_str);
                reply.entry(
                    &TTL,
                    &Self::file_attributes(ino, &metadata),
                    fuser::Generation(0),
                );
            }
            Ok(_) => reply.error(Errno::ENOENT),
            Err(error) => reply.error(Self::errno(&error)),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        if ino == ROOT_INODE {
            reply.attr(&TTL, &self.root_attributes());
            return;
        }

        match self.path_for_inode(ino) {
            Ok(Some(path)) => match fs::metadata(path) {
                Ok(metadata) => {
                    reply.attr(&TTL, &Self::file_attributes(ino, &metadata));
                }
                Err(error) => reply.error(Self::errno(&error)),
            },
            Ok(None) => reply.error(Errno::ENOENT),
            Err(error) => reply.error(Self::errno(&error)),
        }
    }

    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        _mode: Option<u32>,
        _uid: Option<u32>,
        _gid: Option<u32>,
        size: Option<u64>,
        _atime: Option<fuser::TimeOrNow>,
        _mtime: Option<fuser::TimeOrNow>,
        _ctime: Option<SystemTime>,
        _fh: Option<FileHandle>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<fuser::BsdFileFlags>,
        _kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        if ino == ROOT_INODE {
            reply.attr(&TTL, &self.root_attributes());
            return;
        }

        let path = match self.path_for_inode(ino) {
            Ok(Some(path)) => path,
            Ok(None) => {
                reply.error(Errno::ENOENT);
                return;
            }
            Err(error) => {
                reply.error(Self::errno(&error));
                return;
            }
        };

        if let Some(new_size) = size {
            match OpenOptions::new()
                .write(true)
                .open(&path)
                .and_then(|file| file.set_len(new_size))
            {
                Ok(()) => {}
                Err(error) => {
                    reply.error(Self::errno(&error));
                    return;
                }
            }
        }

        match fs::metadata(&path) {
            Ok(metadata) => {
                reply.attr(&TTL, &Self::file_attributes(ino, &metadata));
            }
            Err(error) => reply.error(Self::errno(&error)),
        }
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        if ino != ROOT_INODE {
            reply.error(Errno::ENOTDIR);
            return;
        }

        let mut entries = vec![
            (ROOT_INODE, FileType::Directory, ".".to_string()),
            (ROOT_INODE, FileType::Directory, "..".to_string()),
        ];

        match fs::read_dir(&self.storage_path) {
            Ok(directory) => {
                for entry in directory.flatten() {
                    if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
                        continue;
                    }

                    if let Some(name) = entry.file_name().to_str() {
                        entries.push((
                            Self::inode_for_name(name),
                            FileType::RegularFile,
                            name.to_string(),
                        ));
                    }
                }
            }
            Err(error) => {
                reply.error(Self::errno(&error));
                return;
            }
        }

        for (index, (entry_ino, kind, name)) in entries.iter().enumerate().skip(offset as usize) {
            if reply.add(*entry_ino, (index + 1) as u64, *kind, name) {
                break;
            }
        }

        reply.ok();
    }

    fn create(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &std::ffi::OsStr,
        _mode: u32,
        _umask: u32,
        _flags: i32,
        _kill_suid_gid: bool,
        _owner: Owner,
        reply: ReplyCreate,
    ) {
        if parent != ROOT_INODE {
            reply.error(Errno::ENOTDIR);
            return;
        }

        if !Self::safe_name(name) {
            reply.error(Errno::EINVAL);
            return;
        }

        let name_str = match name.to_str() {
            Some(value) => value,
            None => {
                reply.error(Errno::EINVAL);
                return;
            }
        };

        let path = self.storage_path.join(name);

        match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => {
                let ino = Self::inode_for_name(name_str);

                match file.metadata() {
                    Ok(metadata) => reply.created(
                        &TTL,
                        &Self::file_attributes(ino, &metadata),
                        fuser::Generation(0),
                        FileHandle(0),
                        fuser::FopenFlags::empty(),
                    ),
                    Err(error) => reply.error(Self::errno(&error)),
                }
            }
            Err(error) => reply.error(Self::errno(&error)),
        }
    }

    fn open(
        &self,
        _req: &Request,
        ino: INodeNo,
        _flags: OpenFlags,
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        match self.path_for_inode(ino) {
            Ok(Some(_)) => reply.opened(FileHandle(0), fuser::FopenFlags::empty()),
            Ok(None) => reply.error(Errno::ENOENT),
            Err(error) => reply.error(Self::errno(&error)),
        }
    }

    fn read(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        reply: ReplyData,
    ) {
        let path = match self.path_for_inode(ino) {
            Ok(Some(path)) => path,
            Ok(None) => {
                reply.error(Errno::ENOENT);
                return;
            }
            Err(error) => {
                reply.error(Self::errno(&error));
                return;
            }
        };

        let mut file = match File::open(path) {
            Ok(file) => file,
            Err(error) => {
                reply.error(Self::errno(&error));
                return;
            }
        };

        if let Err(error) = file.seek(SeekFrom::Start(offset)) {
            reply.error(Self::errno(&error));
            return;
        }

        let mut buffer = vec![0; size as usize];

        match file.read(&mut buffer) {
            Ok(bytes) => reply.data(&buffer[..bytes]),
            Err(error) => reply.error(Self::errno(&error)),
        }
    }

    fn write(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: fuser::WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<fuser::LockOwner>,
        reply: ReplyWrite,
    ) {
        let path = match self.path_for_inode(ino) {
            Ok(Some(path)) => path,
            Ok(None) => {
                reply.error(Errno::ENOENT);
                return;
            }
            Err(error) => {
                reply.error(Self::errno(&error));
                return;
            }
        };

        let mut file = match OpenOptions::new().write(true).open(path) {
            Ok(file) => file,
            Err(error) => {
                reply.error(Self::errno(&error));
                return;
            }
        };

        if let Err(error) = file.seek(SeekFrom::Start(offset)) {
            reply.error(Self::errno(&error));
            return;
        }

        match file.write(data) {
            Ok(bytes) => reply.written(bytes as u32),
            Err(error) => reply.error(Self::errno(&error)),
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

    let config = FilesystemConfig::new(
        project_path.join("vault-storage"),
        project_path.join("mountpoint"),
    );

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
