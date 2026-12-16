//! Descriptor-relative scratch broker. Paths from Wasm never become host paths.
use northstar_os_core::permissions::FileObjectId;
use rustix::{
    fs::{self, Mode, OFlags, ResolveFlags},
    io::Errno,
};
use std::{
    fs::File,
    io::{self, Read, Write},
    num::NonZeroU64,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

pub struct Scratch {
    dir: File,
    object: FileObjectId,
}

static NEXT_OBJECT: AtomicU64 = AtomicU64::new(1);
const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_MAGICLINKS)
    .union(ResolveFlags::NO_XDEV);

#[derive(Debug)]
pub(crate) enum ScratchError {
    Path,
    Io,
}

fn io_error(_: io::Error) -> ScratchError {
    ScratchError::Io
}
fn resolve_error(error: Errno) -> ScratchError {
    match error {
        Errno::LOOP
        | Errno::XDEV
        | Errno::NOTDIR
        | Errno::ISDIR
        | Errno::PERM
        | Errno::ACCESS
        | Errno::AGAIN => ScratchError::Path,
        _ => ScratchError::Io,
    }
}

impl Scratch {
    /// `path` is trusted provisioning, not guest input. Keep the scratch tree
    /// private, local, and distinct from the journal and its anchor.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let dir = File::from(fs::open(
            path.as_ref(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        if dir.metadata()?.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "scratch directory is not private",
            ));
        }
        let id = NEXT_OBJECT
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                if n == 0 {
                    None
                } else {
                    Some(n.checked_add(1).unwrap_or(0))
                }
            })
            .map_err(|_| io::Error::other("scratch object IDs exhausted"))?;
        Ok(Self {
            dir,
            object: FileObjectId(NonZeroU64::new(id).expect("allocated nonzero ID")),
        })
    }

    pub fn object(&self) -> FileObjectId {
        self.object
    }

    fn with_parent<T>(
        &self,
        path: &str,
        f: impl FnOnce(&File, &str) -> Result<T, ScratchError>,
    ) -> Result<T, ScratchError> {
        if let Some((prefix, name)) = path.rsplit_once('/') {
            let parent = File::from(
                fs::openat2(
                    &self.dir,
                    prefix,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                    RESOLVE,
                )
                .map_err(resolve_error)?,
            );
            f(&parent, name)
        } else {
            f(&self.dir, path)
        }
    }

    pub(crate) fn valid_path(bytes: &[u8]) -> Option<&str> {
        let path = std::str::from_utf8(bytes).ok()?;
        if path.contains('\0')
            || path
                .split('/')
                .any(|component| matches!(component, "" | "." | ".."))
        {
            return None;
        }
        Some(path)
    }

    fn check_regular(file: &File) -> Result<(), ScratchError> {
        let stat = file.metadata().map_err(io_error)?;
        // A hard link can point to an inode outside the isolated scratch tree.
        if !stat.is_file() || stat.nlink() != 1 {
            return Err(ScratchError::Path);
        }
        Ok(())
    }

    fn existing(fd: std::os::fd::OwnedFd, flags: OFlags) -> Result<File, ScratchError> {
        let identity = File::from(fd);
        Self::check_regular(&identity)?;
        // Linux O_PATH pins the vetted inode without invoking device/FIFO open
        // handlers. Reopen the exact live fd through trusted procfs; never use
        // this reserved path for a string controlled by the guest.
        let procfd = format!("/proc/self/fd/{}", identity.as_raw_fd());
        let file = File::from(
            fs::open(
                procfd,
                flags | OFlags::CLOEXEC | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .map_err(resolve_error)?,
        );
        Self::check_regular(&file)?;
        Ok(file)
    }

    pub(crate) fn read(&self, path: &str, size: usize) -> Result<Vec<u8>, ScratchError> {
        self.with_parent(path, |parent, name| {
            let fd = fs::openat2(
                parent,
                name,
                OFlags::PATH | OFlags::CLOEXEC,
                Mode::empty(),
                RESOLVE,
            )
            .map_err(resolve_error)?;
            let file = Self::existing(fd, OFlags::RDONLY)?;
            let mut bytes = Vec::new();
            file.take(size as u64)
                .read_to_end(&mut bytes)
                .map_err(io_error)?;
            Ok(bytes)
        })
    }

    pub(crate) fn write(&self, path: &str, bytes: &[u8]) -> Result<(), ScratchError> {
        self.with_parent(path, |parent, name| {
            let mut file = match fs::openat2(
                parent,
                name,
                OFlags::PATH | OFlags::CLOEXEC,
                Mode::empty(),
                RESOLVE,
            ) {
                Ok(fd) => Self::existing(fd, OFlags::WRONLY)?,
                Err(Errno::NOENT) => File::from(
                    fs::openat2(
                        parent,
                        name,
                        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
                        Mode::RUSR | Mode::WUSR,
                        RESOLVE,
                    )
                    .map_err(resolve_error)?,
                ),
                Err(error) => return Err(resolve_error(error)),
            };
            Self::check_regular(&file)?;
            file.set_len(0).map_err(io_error)?;
            file.write_all(bytes).map_err(io_error)?;
            file.sync_all().map_err(io_error)?;
            parent.sync_all().map_err(io_error)
        })
    }
}
