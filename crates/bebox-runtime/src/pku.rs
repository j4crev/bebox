//! Hardware Memory Protection Keys (Intel/AMD PKU — `pkey_mprotect` / `WRPKRU`).
//!
//! Partitions sensitive host memory (such as `[outbound]` credentials) into a
//! dedicated hardware memory domain inside the single `bebox` process:
//!
//! - Before invoking a Tier 2 native Rust handler, `bebox` executes a single
//!   unprivileged `WRPKRU` instruction (~20 ns) setting `PKEY_DISABLE_ACCESS`
//!   on the vault's protection key.
//! - Any stray or malicious memory read/write into the vault page from the
//!   handler triggers an immediate hardware `SIGSEGV` (`SEGV_PKUERR`).
//! - Inside the host trampoline (`BoxHost::fetch`), `with_domain_unlocked`
//!   briefly clears the key bit to read the credential and re-locks on return
//!   (via a panic-safe `Drop` guard).
//! - Automatically falls back cleanly on platforms/CPUs without PKU support.

use std::collections::BTreeMap;
use std::sync::Mutex;

const VAULT_INITIAL_BYTES: usize = 64 * 1024; // 64 KiB initial page-aligned protected vault
const VAULT_MAX_BYTES: usize = 16 * 1024 * 1024; // 16 MiB maximum dynamic PKU vault capacity

/// Hardware PKU capability status probed at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PkuStatus {
    pub hardware_enabled: bool,
    pub pkey: Option<i32>,
}

/// Hardware-isolated secret vault backed by a `pkey_mprotect` memory domain on
/// Linux x86_64 CPUs with PKU (`ospke`), with a safe software fallback elsewhere.
pub struct PkuVault {
    inner: Mutex<VaultInner>,
    hardware_enabled: bool,
    pkey: i32,
}

struct VaultInner {
    /// When `hardware_enabled == true`, points to a `page_cap`-byte `mmap`
    /// region guarded by `pkey` (grows dynamically up to `VAULT_MAX_BYTES`).
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    page_ptr: *mut u8,
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    page_cap: usize,
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    used_len: usize,
    /// Software fallback map when PKU is unavailable on the host CPU/OS.
    fallback: BTreeMap<String, String>,
}

// SAFETY: `page_ptr` is exclusively synchronized behind `self.inner: Mutex<VaultInner>`.
unsafe impl Send for PkuVault {}
unsafe impl Sync for PkuVault {}

impl PkuVault {
    /// Creates a new [`PkuVault`], probing hardware PKU support automatically.
    pub fn new() -> Self {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            if let Some((pkey, ptr)) = try_alloc_pku_page(VAULT_INITIAL_BYTES) {
                return Self {
                    inner: Mutex::new(VaultInner {
                        page_ptr: ptr,
                        page_cap: VAULT_INITIAL_BYTES,
                        used_len: 0,
                        fallback: BTreeMap::new(),
                    }),
                    hardware_enabled: true,
                    pkey,
                };
            }
            Self {
                inner: Mutex::new(VaultInner {
                    page_ptr: std::ptr::null_mut(),
                    page_cap: 0,
                    used_len: 0,
                    fallback: BTreeMap::new(),
                }),
                hardware_enabled: false,
                pkey: -1,
            }
        }

        #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
        {
            Self {
                inner: Mutex::new(VaultInner {
                    fallback: BTreeMap::new(),
                }),
                hardware_enabled: false,
                pkey: -1,
            }
        }
    }

    pub fn status(&self) -> PkuStatus {
        PkuStatus {
            hardware_enabled: self.hardware_enabled,
            pkey: if self.hardware_enabled {
                Some(self.pkey)
            } else {
                None
            },
        }
    }

    fn read_locked(&self, guard: &VaultInner) -> Result<BTreeMap<String, String>, String> {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        if self.hardware_enabled && !guard.page_ptr.is_null() {
            if guard.used_len == 0 {
                return Ok(BTreeMap::new());
            }
            // SAFETY: `page_ptr..page_ptr+used_len` is valid initialized memory unlocked via PKRU.
            let slice = unsafe { std::slice::from_raw_parts(guard.page_ptr, guard.used_len) };
            return serde_json::from_slice(slice)
                .map_err(|e| format!("corrupt PKU vault payload: {e}"));
        }
        Ok(guard.fallback.clone())
    }

    fn write_locked(
        &self,
        guard: &mut VaultInner,
        secrets: &BTreeMap<String, String>,
    ) -> Result<(), String> {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        if self.hardware_enabled && !guard.page_ptr.is_null() {
            if secrets.is_empty() {
                // SAFETY: `page_ptr` is a valid `page_cap` mmap region, unlocked via PKRU,
                // and exclusively accessed under `self.inner` mutex.
                unsafe {
                    std::ptr::write_bytes(guard.page_ptr, 0, guard.page_cap);
                }
                guard.used_len = 0;
                return Ok(());
            }
            let mut bytes = serde_json::to_vec(secrets).map_err(|e| e.to_string())?;
            if bytes.len() > VAULT_MAX_BYTES {
                for b in &mut bytes {
                    unsafe { std::ptr::write_volatile(b, 0) };
                }
                return Err(format!(
                    "secret vault exceeds {} MiB PKU capacity",
                    VAULT_MAX_BYTES / (1024 * 1024)
                ));
            }
            if bytes.len() > guard.page_cap {
                let new_cap = bytes
                    .len()
                    .next_power_of_two()
                    .max(guard.page_cap.saturating_mul(2))
                    .min(VAULT_MAX_BYTES);
                let Some(new_ptr) = alloc_pku_region_for_key(self.pkey, new_cap) else {
                    for b in &mut bytes {
                        unsafe { std::ptr::write_volatile(b, 0) };
                    }
                    return Err(format!(
                        "failed expanding PKU vault region to {new_cap} bytes"
                    ));
                };
                // Zeroize & unmap old protected page after allocating the replacement.
                unsafe {
                    std::ptr::write_bytes(guard.page_ptr, 0, guard.page_cap);
                    libc::munmap(guard.page_ptr as *mut libc::c_void, guard.page_cap);
                }
                guard.page_ptr = new_ptr;
                guard.page_cap = new_cap;
            }
            // SAFETY: `page_ptr` is a valid `page_cap` mmap region, unlocked via PKRU,
            // and exclusively accessed under `self.inner` mutex.
            unsafe {
                std::ptr::write_bytes(guard.page_ptr, 0, guard.page_cap);
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), guard.page_ptr, bytes.len());
            }
            guard.used_len = bytes.len();
            for b in &mut bytes {
                unsafe { std::ptr::write_volatile(b, 0) };
            }
            return Ok(());
        }
        guard.fallback = secrets.clone();
        Ok(())
    }

    /// Stores a secret map inside the PKU-protected memory domain.
    pub fn store_secrets(&self, secrets: &BTreeMap<String, String>) -> Result<(), String> {
        self.with_domain_unlocked(|| {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            self.write_locked(&mut guard, secrets)
        })
    }

    /// Merges new or updated secret entries atomically into the PKU-protected memory
    /// domain (used on hot-deploy so version-pinned workflows keep their prior secrets too).
    pub fn upsert_secrets(&self, extra: &BTreeMap<String, String>) -> Result<(), String> {
        if extra.is_empty() {
            return Ok(());
        }
        self.with_domain_unlocked(|| {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut merged = self.read_locked(&guard)?;
            for (k, v) in extra {
                merged.insert(k.clone(), v.clone());
            }
            let res = self.write_locked(&mut guard, &merged);
            for v in merged.values_mut() {
                zeroize_vault_string(v);
            }
            res
        })
    }

    /// Removes all secret entries whose key starts with `prefix` and rewrites
    /// the PKU-protected page, returning the number of entries removed.
    pub fn try_remove_prefix(&self, prefix: &str) -> Result<usize, String> {
        self.with_domain_unlocked(|| {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut cur = self.read_locked(&guard)?;
            let before = cur.len();
            cur.retain(|k, _| !k.starts_with(prefix));
            let removed = before.saturating_sub(cur.len());
            let res = if removed > 0 {
                self.write_locked(&mut guard, &cur).map(|()| removed)
            } else {
                Ok(0)
            };
            for v in cur.values_mut() {
                zeroize_vault_string(v);
            }
            res
        })
    }

    /// Removes all secret entries whose key starts with `prefix`, logging on vault write errors.
    pub fn remove_prefix(&self, prefix: &str) -> usize {
        match self.try_remove_prefix(prefix) {
            Ok(n) => n,
            Err(e) => {
                tracing::error!(prefix = %prefix, error = %e, "failed removing PKU vault entries");
                0
            }
        }
    }

    /// Removes all version-scoped secret entries (`v{version}:...`) from the vault.
    pub fn remove_version(&self, version: u64) -> usize {
        self.remove_prefix(&format!("v{version}:"))
    }

    /// Briefly unlocks PKU to resolve only the requested outbound service headers
    /// (`v{version}:{service}:{hdr}` with fallback to `{service}:{hdr}` or raw default),
    /// immediately re-locking PKRU before returning.
    pub fn resolve_service_headers(
        &self,
        version: u64,
        service: &str,
        headers: &[(String, String)],
    ) -> Result<BTreeMap<String, String>, String> {
        self.with_domain_unlocked(|| {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut vault = self.read_locked(&guard)?;
            let mut injected = BTreeMap::new();
            for (k, v) in headers {
                let resolved = vault
                    .get(&format!("v{version}:{service}:{k}"))
                    .or_else(|| vault.get(&format!("{service}:{k}")))
                    .cloned()
                    .unwrap_or_else(|| v.clone());
                injected.insert(k.clone(), resolved);
            }
            for val in vault.values_mut() {
                zeroize_vault_string(val);
            }
            Ok(injected)
        })
    }

    /// Reads all secrets from the PKU-protected vault (briefly unlocking PKRU
    /// inside the host trampoline and restoring it on return).
    pub fn read_all_secrets(&self) -> BTreeMap<String, String> {
        self.with_domain_unlocked(|| {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            match self.read_locked(&guard) {
                Ok(map) => map,
                Err(e) => {
                    tracing::error!(error = %e, "failed reading PKU vault");
                    BTreeMap::new()
                }
            }
        })
    }

    /// Returns `true` if hardware PKU is active AND the current thread's PKRU
    /// register currently denies access to this vault's protection key.
    pub fn is_domain_locked_now(&self) -> bool {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        if self.hardware_enabled && self.pkey > 0 {
            let pkru = read_pkru();
            let mask = 0b11u32 << (2 * self.pkey as u32);
            return (pkru & mask) == mask;
        }
        false
    }

    /// Executes `f` with the vault's hardware protection key **LOCKED**
    /// (`PKEY_DISABLE_ACCESS | PKEY_DISABLE_WRITE`), automatically restoring
    /// the prior `PKRU` register even if `f` panics.
    pub fn with_domain_locked<R>(&self, f: impl FnOnce() -> R) -> R {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        let _guard = if self.hardware_enabled && self.pkey > 0 {
            let prev = read_pkru();
            let locked = prev | (0b11u32 << (2 * self.pkey as u32));
            write_pkru(locked);
            Some(PkruRestoreGuard { prev })
        } else {
            None
        };
        f()
    }

    /// Executes `f` with the vault's hardware protection key **UNLOCKED**
    /// inside a vetted host trampoline, restoring the prior `PKRU` state on exit.
    pub fn with_domain_unlocked<R>(&self, f: impl FnOnce() -> R) -> R {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        let _guard = if self.hardware_enabled && self.pkey > 0 {
            let prev = read_pkru();
            let unlocked = prev & !(0b11u32 << (2 * self.pkey as u32));
            write_pkru(unlocked);
            Some(PkruRestoreGuard { prev })
        } else {
            None
        };
        f()
    }
}

impl Default for PkuVault {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for PkuVault {
    fn drop(&mut self) {
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        if self.hardware_enabled {
            self.with_domain_unlocked(|| {
                let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if !guard.page_ptr.is_null() && guard.page_cap > 0 {
                    unsafe {
                        std::ptr::write_bytes(guard.page_ptr, 0, guard.page_cap);
                        libc::munmap(guard.page_ptr as *mut libc::c_void, guard.page_cap);
                    }
                    guard.page_ptr = std::ptr::null_mut();
                    guard.page_cap = 0;
                }
                for v in guard.fallback.values_mut() {
                    zeroize_vault_string(v);
                }
                guard.fallback.clear();
            });
            unsafe {
                libc::syscall(libc::SYS_pkey_free, self.pkey);
            }
            return;
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for v in guard.fallback.values_mut() {
            zeroize_vault_string(v);
        }
        guard.fallback.clear();
    }
}

pub(crate) fn zeroize_vault_string(s: &mut String) {
    // SAFETY: Overwriting valid UTF-8 bytes with ASCII `0` preserves UTF-8 validity before clearing.
    unsafe {
        for b in s.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    s.clear();
    s.shrink_to_fit();
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct PkruRestoreGuard {
    prev: u32,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl Drop for PkruRestoreGuard {
    fn drop(&mut self) {
        write_pkru(self.prev);
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[inline]
fn read_pkru() -> u32 {
    let eax: u32;
    unsafe {
        std::arch::asm!(
            "xor ecx, ecx",
            "rdpkru",
            out("eax") eax,
            out("edx") _,
            out("ecx") _,
            options(nomem, nostack, preserves_flags),
        );
    }
    eax
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[inline]
fn write_pkru(pkru: u32) {
    unsafe {
        std::arch::asm!(
            "xor ecx, ecx",
            "xor edx, edx",
            "wrpkru",
            in("eax") pkru,
            out("ecx") _,
            out("edx") _,
            options(nomem, nostack, preserves_flags),
        );
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn alloc_pku_region_for_key(pkey: i32, len: usize) -> Option<*mut u8> {
    unsafe {
        let ptr = libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        if ptr == libc::MAP_FAILED {
            return None;
        }
        let rc = libc::syscall(
            libc::SYS_pkey_mprotect,
            ptr,
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            pkey,
        );
        if rc != 0 {
            libc::munmap(ptr, len);
            return None;
        }
        Some(ptr as *mut u8)
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn try_alloc_pku_page(len: usize) -> Option<(i32, *mut u8)> {
    unsafe {
        // Default-deny access on all threads until `with_domain_unlocked` is entered.
        // Linux uapi constants (`<asm-generic/mman-common.h>`).
        const PKEY_DISABLE_ACCESS: u32 = 0x1;
        const PKEY_DISABLE_WRITE: u32 = 0x2;
        let init_rights = PKEY_DISABLE_ACCESS | PKEY_DISABLE_WRITE;
        let pkey = libc::syscall(libc::SYS_pkey_alloc, 0u32, init_rights) as i32;
        if pkey <= 0 {
            if pkey == 0 {
                libc::syscall(libc::SYS_pkey_free, pkey);
            }
            return None;
        }
        let Some(ptr) = alloc_pku_region_for_key(pkey, len) else {
            libc::syscall(libc::SYS_pkey_free, pkey);
            return None;
        };
        Some((pkey, ptr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_grows_dynamically_beyond_64kib_and_roundtrips() {
        let vault = PkuVault::new();
        let mut secrets = BTreeMap::new();
        let val = "s".repeat(128 * 1024);
        secrets.insert("svc:Authorization".to_string(), val.clone());
        vault.store_secrets(&secrets).unwrap();

        let resolved = vault
            .resolve_service_headers(1, "svc", &[("Authorization".to_string(), String::new())])
            .unwrap();
        assert_eq!(resolved.get("Authorization").unwrap(), &val);

        assert_eq!(vault.try_remove_prefix("svc:").unwrap(), 1);
        assert!(vault.read_all_secrets().is_empty());
    }
}
