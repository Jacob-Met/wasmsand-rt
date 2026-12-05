#![forbid(unsafe_code)]
//! A deterministic, capability-relative filesystem for WASI Preview 1 hosts.
//! Descriptor 3 preopens an empty virtual root. Forked instances initially
//! share file contents and namespace entries, and have independent cursors.
//! The quota counts logical file bytes per instance, including sparse holes.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub const ROOT: u32 = 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    BadFd,
    NotDirectory,
    IsDirectory,
    NotCapable,
    Invalid,
    NotFound,
    Exists,
    Quota,
    Overflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rights(u8);
impl Rights {
    pub const READ: Self = Self(1);
    pub const WRITE: Self = Self(2);
    pub const READ_WRITE: Self = Self(3);
    fn allows(self, wanted: Self) -> bool {
        self.0 & wanted.0 == wanted.0
    }
}

#[derive(Clone, Debug)]
enum Descriptor {
    Directory {
        path: Vec<u8>,
        rights: Rights,
    },
    File {
        path: Vec<u8>,
        rights: Rights,
        cursor: u64,
    },
}

#[derive(Clone)]
pub struct Vfs {
    files: Arc<BTreeMap<Vec<u8>, Arc<Vec<u8>>>>,
    directories: Arc<BTreeSet<Vec<u8>>>,
    fds: BTreeMap<u32, Descriptor>,
    next_fd: u64,
    used: usize,
    quota: usize,
    clock: u64,
    rng: u64,
    pending: [u8; 8],
    available: usize,
}

impl Vfs {
    pub fn new(quota: usize, initial_time_ns: u64, seed: u64) -> Self {
        let root = Vec::new();
        Self {
            files: Arc::default(),
            directories: Arc::new(BTreeSet::from([root.clone()])),
            fds: BTreeMap::from([(
                ROOT,
                Descriptor::Directory {
                    path: root,
                    rights: Rights::READ_WRITE,
                },
            )]),
            next_fd: u64::from(ROOT) + 1,
            used: 0,
            quota,
            clock: initial_time_ns,
            rng: seed,
            pending: [0; 8],
            available: 0,
        }
    }

    pub fn used_bytes(&self) -> usize {
        self.used
    }
    pub fn clock_time_get(&self) -> u64 {
        self.clock
    }
    pub fn advance_time(&mut self, nanos: u64) -> Result<u64, Error> {
        self.clock = self.clock.checked_add(nanos).ok_or(Error::Overflow)?;
        Ok(self.clock)
    }

    /// Reproducible SplitMix64 stream, including across differently sized reads.
    pub fn random_get(&mut self, dst: &mut [u8]) {
        for byte in dst {
            if self.available == 0 {
                self.rng = self.rng.wrapping_add(0x9e3779b97f4a7c15);
                let mut word = self.rng;
                word = (word ^ (word >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
                word = (word ^ (word >> 27)).wrapping_mul(0x94d049bb133111eb);
                self.pending = (word ^ (word >> 31)).to_le_bytes();
                self.available = 8;
            }
            *byte = self.pending[8 - self.available];
            self.available -= 1;
        }
    }

    fn resolve(&self, fd: u32, path: &[u8], wanted: Rights) -> Result<Vec<u8>, Error> {
        let Descriptor::Directory { path: base, rights } = self.fds.get(&fd).ok_or(Error::BadFd)?
        else {
            return Err(Error::NotDirectory);
        };
        if !rights.allows(wanted) {
            return Err(Error::NotCapable);
        }
        if path.starts_with(b"/") {
            return Err(Error::NotCapable);
        }
        if path.is_empty() || path.contains(&0) {
            return Err(Error::Invalid);
        }
        let mut name = base.clone();
        for component in path.split(|&c| c == b'/') {
            if component == b".." {
                return Err(Error::NotCapable);
            }
            if component.is_empty() {
                return Err(Error::Invalid);
            }
            if !self.directories.contains(&name) {
                return Err(if self.files.contains_key(&name) {
                    Error::NotDirectory
                } else {
                    Error::NotFound
                });
            }
            if component == b"." {
                continue;
            }
            if component.len() > 255
                || name.len() + component.len() + usize::from(!name.is_empty()) > 4096
            {
                return Err(Error::Invalid);
            }
            if !name.is_empty() {
                name.push(b'/');
            }
            name.extend_from_slice(component);
        }
        Ok(name)
    }

    fn reserve_fd(&self) -> Result<u32, Error> {
        u32::try_from(self.next_fd).map_err(|_| Error::Overflow)
    }

    fn install(&mut self, fd: u32, entry: Descriptor) -> u32 {
        self.fds.insert(fd, entry);
        self.next_fd += 1;
        fd
    }

    pub fn path_create_directory(&mut self, fd: u32, path: &[u8]) -> Result<(), Error> {
        let path = self.resolve(fd, path, Rights::WRITE)?;
        if self.directories.contains(&path) || self.files.contains_key(&path) {
            return Err(Error::Exists);
        }
        Arc::make_mut(&mut self.directories).insert(path);
        Ok(())
    }

    pub fn open_directory(&mut self, fd: u32, path: &[u8], rights: Rights) -> Result<u32, Error> {
        let path = self.resolve(fd, path, rights)?;
        if !self.directories.contains(&path) {
            return Err(if self.files.contains_key(&path) {
                Error::NotDirectory
            } else {
                Error::NotFound
            });
        }
        let fd = self.reserve_fd()?;
        Ok(self.install(fd, Descriptor::Directory { path, rights }))
    }

    pub fn path_open(
        &mut self,
        fd: u32,
        path: &[u8],
        rights: Rights,
        create: bool,
    ) -> Result<u32, Error> {
        let needed = if create {
            Rights(rights.0 | Rights::WRITE.0)
        } else {
            rights
        };
        let path = self.resolve(fd, path, needed)?;
        if self.directories.contains(&path) {
            return Err(Error::IsDirectory);
        }
        let fd = self.reserve_fd()?;
        if !self.files.contains_key(&path) {
            if !create {
                return Err(Error::NotFound);
            }
            Arc::make_mut(&mut self.files).insert(path.clone(), Arc::default());
        }
        Ok(self.install(
            fd,
            Descriptor::File {
                path,
                rights,
                cursor: 0,
            },
        ))
    }

    pub fn fd_close(&mut self, fd: u32) -> Result<(), Error> {
        self.fds.remove(&fd).map(|_| ()).ok_or(Error::BadFd)
    }

    pub fn fd_seek(&mut self, fd: u32, pos: std::io::SeekFrom) -> Result<u64, Error> {
        let Descriptor::File { path, cursor, .. } = self.fds.get_mut(&fd).ok_or(Error::BadFd)?
        else {
            return Err(Error::IsDirectory);
        };
        let new = match pos {
            std::io::SeekFrom::Start(n) => n,
            std::io::SeekFrom::Current(n) => cursor.checked_add_signed(n).ok_or(Error::Invalid)?,
            std::io::SeekFrom::End(n) => (self.files[path].len() as u64)
                .checked_add_signed(n)
                .ok_or(Error::Invalid)?,
        };
        *cursor = new;
        Ok(new)
    }

    pub fn fd_read(&mut self, fd: u32, dst: &mut [u8]) -> Result<usize, Error> {
        let Descriptor::File {
            path,
            rights,
            cursor,
        } = self.fds.get_mut(&fd).ok_or(Error::BadFd)?
        else {
            return Err(Error::IsDirectory);
        };
        if !rights.allows(Rights::READ) {
            return Err(Error::NotCapable);
        }
        let data = &self.files[path];
        let offset = usize::try_from(*cursor)
            .unwrap_or(usize::MAX)
            .min(data.len());
        let count = dst.len().min(data.len() - offset);
        dst[..count].copy_from_slice(&data[offset..offset + count]);
        *cursor += count as u64;
        Ok(count)
    }

    pub fn fd_write(&mut self, fd: u32, input: &[u8]) -> Result<usize, Error> {
        let Descriptor::File {
            path,
            rights,
            cursor,
        } = self.fds.get_mut(&fd).ok_or(Error::BadFd)?
        else {
            return Err(Error::IsDirectory);
        };
        if !rights.allows(Rights::WRITE) {
            return Err(Error::NotCapable);
        }
        if input.is_empty() {
            return Ok(0);
        }
        let end = cursor
            .checked_add(input.len() as u64)
            .ok_or(Error::Overflow)?;
        let end = usize::try_from(end).map_err(|_| Error::Quota)?;
        let growth = end.saturating_sub(self.files[path].len());
        if growth > self.quota - self.used || end > isize::MAX as usize {
            return Err(Error::Quota);
        }
        let data = Arc::make_mut(Arc::make_mut(&mut self.files).get_mut(path).unwrap());
        if growth > 0 {
            data.try_reserve_exact(growth).map_err(|_| Error::Quota)?;
            data.resize(end, 0);
        }
        data[end - input.len()..end].copy_from_slice(input);
        *cursor = end as u64;
        self.used += growth;
        Ok(input.len())
    }

    pub fn fd_set_len(&mut self, fd: u32, len: usize) -> Result<(), Error> {
        let Descriptor::File { path, rights, .. } = self.fds.get(&fd).ok_or(Error::BadFd)? else {
            return Err(Error::IsDirectory);
        };
        if !rights.allows(Rights::WRITE) {
            return Err(Error::NotCapable);
        }
        let old = self.files[path].len();
        let growth = len.saturating_sub(old);
        if growth > self.quota - self.used || len > isize::MAX as usize {
            return Err(Error::Quota);
        }
        if old != len {
            let data = Arc::make_mut(Arc::make_mut(&mut self.files).get_mut(path).unwrap());
            if growth > 0 {
                data.try_reserve_exact(growth).map_err(|_| Error::Quota)?;
            }
            data.resize(len, 0);
            self.used = self.used - old + len;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::SeekFrom;

    #[test]
    fn subdirectory_capabilities_only_shrink() {
        let mut fs = Vfs::new(16, 0, 7);
        fs.path_create_directory(ROOT, b"guest").unwrap();
        let rw = fs
            .open_directory(ROOT, b"guest", Rights::READ_WRITE)
            .unwrap();
        let ro = fs.open_directory(rw, b".", Rights::READ).unwrap();
        let file = fs
            .path_open(rw, b"input", Rights::READ_WRITE, true)
            .unwrap();
        fs.fd_write(file, b"ok").unwrap();
        for path in [
            b"/etc/passwd".as_slice(),
            b"../guest/input",
            b"./../guest/input",
        ] {
            assert_eq!(
                fs.path_open(ro, path, Rights::READ, false),
                Err(Error::NotCapable)
            );
        }
        assert_eq!(
            fs.path_open(ro, b"missing", Rights::READ, true),
            Err(Error::NotCapable)
        );
        assert_eq!(
            fs.open_directory(ro, b".", Rights::READ_WRITE),
            Err(Error::NotCapable)
        );
        assert_eq!(
            fs.path_open(ro, b"input", Rights::WRITE, false),
            Err(Error::NotCapable)
        );
        let reader = fs.path_open(ro, b"input", Rights::READ, false).unwrap();
        assert_eq!(fs.fd_write(reader, b"!"), Err(Error::NotCapable));
        assert_eq!(
            fs.path_open(reader, b"input", Rights::READ, false),
            Err(Error::NotDirectory)
        );
        assert_eq!(
            fs.path_open(rw, b"input/child", Rights::READ, true),
            Err(Error::NotDirectory)
        );
        fs.fd_close(ROOT).unwrap();
        let mut out = [0; 2];
        assert_eq!(fs.fd_read(reader, &mut out), Ok(2));
        assert_eq!(&out, b"ok");
        fs.fd_close(reader).unwrap();
        assert_eq!(fs.fd_read(reader, &mut out), Err(Error::BadFd));
    }

    #[test]
    fn sparse_extensions_debit_once_and_failed_writes_leave_cursor_and_bytes_intact() {
        let mut fs = Vfs::new(8, 0, 0);
        let fd = fs
            .path_open(ROOT, b"one", Rights::READ_WRITE, true)
            .unwrap();
        let other = fs
            .path_open(ROOT, b"two", Rights::READ_WRITE, true)
            .unwrap();
        fs.fd_seek(fd, SeekFrom::Start(5)).unwrap();
        fs.fd_write(fd, b"xy").unwrap();
        fs.fd_write(other, b"z").unwrap();
        assert_eq!(fs.used_bytes(), 8);
        assert_eq!(fs.fd_write(fd, b"!"), Err(Error::Quota));
        assert_eq!(fs.fd_seek(fd, SeekFrom::Current(0)), Ok(7));
        assert_eq!(fs.fd_set_len(other, 2), Err(Error::Quota));
        fs.fd_seek(fd, SeekFrom::Start(0)).unwrap();
        let mut bytes = [0; 7];
        assert_eq!(fs.fd_read(fd, &mut bytes), Ok(7));
        assert_eq!(&bytes, b"\0\0\0\0\0xy");
        fs.fd_set_len(other, 0).unwrap();
        fs.fd_write(fd, b"!").unwrap();
        assert_eq!(fs.used_bytes(), 8);
        fs.fd_seek(fd, SeekFrom::Start(u64::MAX)).unwrap();
        assert_eq!(fs.fd_write(fd, b""), Ok(0));
        assert_eq!(fs.fd_write(fd, b"!"), Err(Error::Overflow));
        assert_eq!(fs.fd_read(fd, &mut bytes), Ok(0));
    }

    #[test]
    fn fork_shares_contents_until_first_write_and_retains_independent_descriptors() {
        let mut parent = Vfs::new(20, 1, 2);
        let fd = parent
            .path_open(ROOT, b"a", Rights::READ_WRITE, true)
            .unwrap();
        parent.fd_write(fd, b"alpha").unwrap();
        let other = parent
            .path_open(ROOT, b"b", Rights::READ_WRITE, true)
            .unwrap();
        parent.fd_write(other, b"beta").unwrap();
        let mut child = parent.clone();
        assert!(Arc::ptr_eq(&parent.files, &child.files));
        child.fd_seek(fd, SeekFrom::Start(0)).unwrap();
        child.fd_write(fd, b"X").unwrap();
        assert!(!Arc::ptr_eq(
            &parent.files[b"a".as_slice()],
            &child.files[b"a".as_slice()]
        ));
        assert!(Arc::ptr_eq(
            &parent.files[b"b".as_slice()],
            &child.files[b"b".as_slice()]
        ));
        assert_eq!(parent.files[b"a".as_slice()].as_slice(), b"alpha");
        assert_eq!(child.files[b"a".as_slice()].as_slice(), b"Xlpha");
        assert_eq!(parent.fd_seek(fd, SeekFrom::Current(0)), Ok(5));
        assert_eq!(child.fd_seek(fd, SeekFrom::Current(0)), Ok(1));
        child.fd_set_len(other, 0).unwrap();
        assert_eq!((parent.used_bytes(), child.used_bytes()), (9, 5));
        child.fd_close(fd).unwrap();
        assert!(parent.fd_seek(fd, SeekFrom::Start(0)).is_ok());
    }

    #[test]
    fn clock_and_random_bytes_replay_from_snapshot() {
        let mut a = Vfs::new(0, u64::MAX - 2, 0);
        let mut all = [0; 19];
        let mut b = a.clone();
        a.random_get(&mut all);
        assert_eq!(&all[..8], &0xe220a8397b1dcdafu64.to_le_bytes());
        let mut chunked = [0; 19];
        for chunk in chunked.chunks_mut(3) {
            b.random_get(chunk);
        }
        assert_eq!(all, chunked);
        let mut c = b.clone();
        let mut p = [0; 13];
        let mut q = [0; 13];
        b.random_get(&mut p);
        c.random_get(&mut q);
        assert_eq!(p, q);
        assert_eq!(a.advance_time(1), Ok(u64::MAX - 1));
        assert_eq!(a.advance_time(2), Err(Error::Overflow));
        assert_eq!(a.clock_time_get(), u64::MAX - 1);
        assert_eq!(b.clock_time_get(), u64::MAX - 2);
    }
}
