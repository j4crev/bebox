//! In-memory, deterministic implementation of [`dimedb::disk::Dir`] and [`Disk`].
//!
//! Allows `bebox-sim` to run the genuine [`dimedb_wasm::dynamic::DynamicEngine`]
//! (WAL, sliced snapshots, CRC32C checks, recovery) completely in memory with
//! zero real filesystem I/O and deterministic frame IDs driven by a `u64` seed.

use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use dimedb::disk::{Dir, Disk};

#[derive(Default)]
struct FileBuf {
    data: Vec<u8>,
}

struct DirInner {
    files: Mutex<BTreeMap<String, Arc<Mutex<FileBuf>>>>,
    id_state: AtomicU64,
}

/// Deterministic in-memory directory implementing [`dimedb::disk::Dir`].
#[derive(Clone)]
pub struct SimDir {
    inner: Arc<DirInner>,
}

impl SimDir {
    pub fn new(seed: u64) -> Self {
        Self {
            inner: Arc::new(DirInner {
                files: Mutex::new(BTreeMap::new()),
                id_state: AtomicU64::new(seed.wrapping_add(0x9e37_79b9_7f4a_7c15)),
            }),
        }
    }
}

pub struct SimDisk {
    buf: Arc<Mutex<FileBuf>>,
}

impl Disk for SimDisk {
    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        let guard = self.buf.lock().unwrap();
        let start = offset as usize;
        let end = start
            .checked_add(out.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "offset overflow"))?;
        if end > guard.data.len() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "read past end of SimDisk",
            ));
        }
        out.copy_from_slice(&guard.data[start..end]);
        Ok(())
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        let mut guard = self.buf.lock().unwrap();
        let start = offset as usize;
        let end = start
            .checked_add(data.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "offset overflow"))?;
        if end > guard.data.len() {
            guard.data.resize(end, 0);
        }
        guard.data[start..end].copy_from_slice(data);
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn len(&mut self) -> io::Result<u64> {
        Ok(self.buf.lock().unwrap().data.len() as u64)
    }

    fn zero_range(&mut self, offset: u64, len: u64) -> io::Result<bool> {
        let mut guard = self.buf.lock().unwrap();
        let start = usize::try_from(offset)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "offset overflow"))?;
        let count = usize::try_from(len)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "length overflow"))?;
        let end = start
            .checked_add(count)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "offset overflow"))?;
        if end > guard.data.len() {
            guard.data.resize(end, 0);
        }
        guard.data[start..end].fill(0);
        Ok(true)
    }
}

impl Dir for SimDir {
    type File = SimDisk;

    fn create(&self, name: &str) -> io::Result<Self::File> {
        let buf = Arc::new(Mutex::new(FileBuf::default()));
        self.inner
            .files
            .lock()
            .unwrap()
            .insert(name.to_string(), Arc::clone(&buf));
        Ok(SimDisk { buf })
    }

    fn open(&self, name: &str) -> io::Result<Self::File> {
        let guard = self.inner.files.lock().unwrap();
        let buf = guard
            .get(name)
            .cloned()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("missing {name}")))?;
        Ok(SimDisk { buf })
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        let mut guard = self.inner.files.lock().unwrap();
        let buf = guard
            .remove(from)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("missing {from}")))?;
        guard.insert(to.to_string(), buf);
        Ok(())
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        let mut guard = self.inner.files.lock().unwrap();
        if guard.remove(name).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("missing {name}"),
            ));
        }
        Ok(())
    }

    fn list(&self) -> io::Result<Vec<String>> {
        Ok(self.inner.files.lock().unwrap().keys().cloned().collect())
    }

    fn sync(&self) -> io::Result<()> {
        Ok(())
    }

    fn new_id(&self) -> io::Result<u64> {
        let mut z = self
            .inner
            .id_state
            .fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed)
            .wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        Ok(z ^ (z >> 31))
    }
}
