// mem.rs — the ONE page-locked allocation primitive for secrets.
//
// Both `LockedKey<N>` (fixed-size keys, crypt.rs/project.rs) and the bridge's
// pending password buffer need the same contract: private anonymous pages,
// mlock/VirtualLock so the secret never swaps, kept out of core dumps, and
// zeroized on drop. It used to be implemented twice (locked_page.rs and the
// bridge's locked.rs), which let the hardening drift between the two. All of
// it lives here now; callers get a runtime-sized buffer and build whatever
// shape they need on top.

use std::io;

use zeroize::Zeroize;

/// Process-wide best-effort core-dump policy. `LockedBuffer::zeroed` tries it
/// lazily when `MADV_DONTDUMP` is unavailable; startup code may call it
/// explicitly. Failure is non-fatal — locked pages are still zeroized on drop.
#[cfg(target_os = "linux")]
pub use imp::disable_core_dumps;

/// A runtime-sized, page-locked secret buffer. Zero-copy: the address handed
/// out by `as_mut_ptr` is stable for the buffer's whole lifetime, so callers
/// can write into it directly and moving the struct copies no secret bytes.
///
/// # Invariants
/// - `ptr` points to a uniquely-owned locked allocation of `page_len` bytes.
/// - `len <= page_len`, and only the first `len` bytes contain secret data.
/// - The address stays valid across moves of this struct (it is a raw pointer).
pub struct LockedBuffer {
	ptr: *mut u8,
	len: usize,
	page_len: usize,
}

// The page is private and uniquely owned; no alias is created by Send/Sync,
// and the address remains valid across moves. All access goes through &self /
// &mut self, which the borrow checker serializes.
unsafe impl Send for LockedBuffer {}
unsafe impl Sync for LockedBuffer {}

impl LockedBuffer {
	/// Allocate a locked, zeroed buffer of `len` bytes.
	///
	/// # Errors
	/// Returns `io::Error` if allocation or locking fails (e.g. no
	/// `CAP_IPC_LOCK` on Linux). There is deliberately no heap fallback: the
	/// core needs mlock for every derived key, so a host that cannot lock one
	/// page cannot use the library at all.
	pub fn zeroed(len: usize) -> io::Result<Self> {
		let (ptr, page_len) = imp::alloc_locked(len)?;
		Ok(Self { ptr, len, page_len })
	}

	/// Stable address for a caller to fill with exactly `len` bytes.
	#[inline]
	pub fn as_mut_ptr(&mut self) -> *mut u8 {
		self.ptr
	}

	/// Borrow the filled bytes.
	#[inline]
	#[must_use]
	pub fn as_bytes(&self) -> &[u8] {
		// SAFETY: `ptr` is a uniquely-owned locked allocation of at least
		// `len` bytes; no other reference into it is live while `&self` is held.
		unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
	}

	/// Mutably borrow the bytes for direct writes into locked memory.
	#[inline]
	pub fn as_mut_bytes(&mut self) -> &mut [u8] {
		// SAFETY: `ptr` is a uniquely-owned locked allocation of at least
		// `len` bytes, and `&mut self` gives exclusive access.
		unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
	}

	/// Length in bytes (the amount the caller wrote, not the page size).
	#[inline]
	#[must_use]
	pub fn len(&self) -> usize {
		self.len
	}

	/// True when zero bytes were requested. Kept alongside `len` for the
	/// standard collection convention.
	#[inline]
	#[must_use]
	pub fn is_empty(&self) -> bool {
		self.len == 0
	}

	/// Stable const address, used by the bridge to verify that a pointer
	/// handed back across FFI still identifies this allocation.
	#[inline]
	#[must_use]
	pub fn as_ptr(&self) -> *const u8 {
		self.ptr
	}
}

impl Drop for LockedBuffer {
	fn drop(&mut self) {
		// SAFETY: uniquely-owned page; no reference outlives `&mut self`.
		unsafe {
			std::slice::from_raw_parts_mut(self.ptr, self.len).zeroize();
			imp::free_locked(self.ptr, self.page_len);
		}
	}
}

#[cfg(test)]
mod tests {
	use super::LockedBuffer;

	#[test]
	fn zeroed_is_zero_and_stable_address() {
		let mut buf = LockedBuffer::zeroed(32).expect("mlock failed");
		assert_eq!(buf.len(), 32);
		assert!(buf.as_bytes().iter().all(|b| *b == 0));
		let addr = buf.as_ptr();
		buf.as_mut_bytes()[0] = 0xAB;
		assert_eq!(buf.as_bytes()[0], 0xAB);
		assert_eq!(buf.as_ptr(), addr, "address must be stable across writes");
	}

	#[test]
	fn moves_keep_the_address_and_drop_is_safe() {
		let buf = LockedBuffer::zeroed(7).expect("mlock failed");
		let addr = buf.as_ptr();
		let moved = buf;
		assert_eq!(moved.as_ptr(), addr);
		drop(moved);
	}
}

#[cfg(unix)]
mod imp {
	use std::io;
	use std::ptr;

	/// Fallback for hosts where `MADV_DONTDUMP` is unavailable: disable core
	/// dumps process-wide. Idempotent; failure is best-effort and never aborts
	/// key derivation.
	#[cfg(target_os = "linux")]
	pub fn disable_core_dumps() -> io::Result<()> {
		let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
		if unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) } != 0 {
			return Err(io::Error::last_os_error());
		}
		limit.rlim_cur = 0;
		if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } != 0 {
			return Err(io::Error::last_os_error());
		}
		Ok(())
	}

	pub fn alloc_locked(size: usize) -> io::Result<(*mut u8, usize)> {
		let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize };
		let len = size.max(1).next_multiple_of(page_size);
		let ptr = unsafe {
			libc::mmap(
				ptr::null_mut(),
				len,
				libc::PROT_READ | libc::PROT_WRITE,
				libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
				-1,
				0,
			)
		};
		if ptr == libc::MAP_FAILED {
			return Err(io::Error::last_os_error());
		}
		if unsafe { libc::mlock(ptr, len) } != 0 {
			let e = io::Error::last_os_error();
			unsafe { libc::munmap(ptr, len) };
			return Err(e);
		}
		// Keep the secret out of core dumps, like OpenSSL's secure heap.
		#[cfg(target_os = "linux")]
		{
			// SAFETY: ptr is page-aligned, non-null, and `len` bytes are a
			// live private anonymous mapping owned by this call; the advice
			// values are constants. No other reference to the page exists.
			unsafe {
				// DONTDUMP takes precedence over /proc/pid/coredump_filter
				// (man madvise(2)); the global fallback is best-effort. A
				// hardened host may refuse both — that must not turn into a
				// key-derivation failure.
				if libc::madvise(ptr, len, libc::MADV_DONTDUMP) != 0 {
					let _ = disable_core_dumps();
				}
				// man madvise(2) recommends WIPEONFORK for "cryptographic
				// secrets": a forked child gets zeros, not a CoW alias.
				// Best-effort (Linux >= 4.14).
				let _ = libc::madvise(ptr, len, libc::MADV_WIPEONFORK);
			}
		}
		Ok((ptr.cast::<u8>(), len))
	}

	pub unsafe fn free_locked(ptr: *mut u8, len: usize) {
		unsafe {
			libc::munlock(ptr.cast_const().cast(), len);
			libc::munmap(ptr as *mut _, len);
		}
	}
}

#[cfg(windows)]
mod imp {
	use std::io;
	use std::ptr;

	const MEM_COMMIT: u32 = 0x1000;
	const MEM_RESERVE: u32 = 0x2000;
	const MEM_RELEASE: u32 = 0x8000;
	const PAGE_READWRITE: u32 = 0x04;
	unsafe extern "system" {
		fn VirtualAlloc(
			lpAddress: *const core::ffi::c_void,
			dwSize: usize,
			flAllocationType: u32,
			flProtect: u32,
		) -> *mut core::ffi::c_void;
		fn VirtualFree(lpAddress: *mut core::ffi::c_void, dwSize: usize, dwFreeType: u32) -> i32;
		fn VirtualLock(lpAddress: *const core::ffi::c_void, dwSize: usize) -> i32;
		fn VirtualUnlock(lpAddress: *const core::ffi::c_void, dwSize: usize) -> i32;
	}

	pub fn alloc_locked(size: usize) -> io::Result<(*mut u8, usize)> {
		// 4096 is universal on modern Windows (x86/x64/ARM64).
		const PAGE_SIZE: usize = 4096;
		let len = size.max(1).next_multiple_of(PAGE_SIZE);
		let ptr =
			unsafe { VirtualAlloc(ptr::null(), len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) };
		if ptr.is_null() {
			return Err(io::Error::last_os_error());
		}
		if unsafe { VirtualLock(ptr, len) } == 0 {
			let e = io::Error::last_os_error();
			unsafe { VirtualFree(ptr, 0, MEM_RELEASE) };
			return Err(e);
		}
		Ok((ptr.cast::<u8>(), len))
	}

	pub unsafe fn free_locked(ptr: *mut u8, len: usize) {
		unsafe {
			VirtualUnlock(ptr.cast_const().cast(), len);
			VirtualFree(ptr.cast(), 0, MEM_RELEASE);
		}
	}
}
