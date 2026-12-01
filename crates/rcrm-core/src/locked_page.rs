// locked_page.rs
// A fixed-size secret key in page-locked memory. The allocation primitive
// lives in mem.rs; this file only provides the `LockedKey<N>` shape used by
// crypt.rs and project.rs. Its public API (new / zeroed / as_bytes /
// as_mut_bytes / Clone / PartialEq / Eq / AsRef / Drop) is unchanged.

use std::io;

use crate::mem::LockedBuffer;

/// A page-locked buffer holding a fixed-size secret.
///
/// The memory is allocated on a private, anonymous page, locked with
/// `mlock` (Unix) or `VirtualLock` (Windows) so it cannot be paged to
/// swap, and is kept out of core dumps on Linux. On drop the contents are
/// zeroized and the page released.
pub struct LockedKey<const N: usize> {
	buf: LockedBuffer,
}

// LockedKey wraps raw memory but the page is private and never aliased.
unsafe impl<const N: usize> Send for LockedKey<N> {}
unsafe impl<const N: usize> Sync for LockedKey<N> {}

impl<const N: usize> LockedKey<N> {
	/// Allocate a locked page and copy `data` into it.
	///
	/// # Errors
	/// Returns `io::Error` if allocation or locking fails.
	pub fn new(data: &[u8; N]) -> io::Result<Self> {
		let mut buf = LockedBuffer::zeroed(N)?;
		buf.as_mut_bytes().copy_from_slice(data);
		Ok(Self { buf })
	}

	/// Allocate a locked page with zeroed memory. Caller writes key material
	/// directly into the locked page via [`as_mut_bytes`] — the key never
	/// touches the stack.
	///
	/// This is the OpenSSL `OPENSSL_secure_zalloc` pattern: allocate locked
	/// memory first, then write the secret into it.
	///
	/// # Errors
	/// Returns `io::Error` if allocation or locking fails.
	pub fn zeroed() -> io::Result<Self> {
		Ok(Self {
			buf: LockedBuffer::zeroed(N)?,
		})
	}

	/// Borrow the key as `&[u8; N]`.
	#[inline]
	pub fn as_bytes(&self) -> &[u8; N] {
		// SAFETY: `buf` owns at least N bytes, was allocated locked and zeroed,
		// and only this `&self` can read it. Its length is exactly N.
		unsafe { &*(self.buf.as_bytes().as_ptr().cast::<[u8; N]>()) }
	}

	/// Mutably borrow the key as `&mut [u8; N]` for direct writes into
	/// locked memory. Used with `zeroed()` to write secrets without stack
	/// exposure.
	#[inline]
	pub fn as_mut_bytes(&mut self) -> &mut [u8; N] {
		// SAFETY: `buf` owns at least N bytes; `&mut self` gives exclusive
		// access. Its length is exactly N.
		unsafe { &mut *(self.buf.as_mut_bytes().as_mut_ptr().cast::<[u8; N]>()) }
	}
}

impl<const N: usize> Clone for LockedKey<N> {
	fn clone(&self) -> Self {
		// Allocate a fresh locked page and copy the key material.
		// Each clone gets its own independently-locked page.
		Self::new(self.as_bytes()).expect("LockedKey clone allocation failed")
	}
}

impl<const N: usize> PartialEq for LockedKey<N> {
	fn eq(&self, other: &Self) -> bool {
		self.as_bytes() == other.as_bytes()
	}
}

impl<const N: usize> Eq for LockedKey<N> {}

impl<const N: usize> AsRef<[u8; N]> for LockedKey<N> {
	fn as_ref(&self) -> &[u8; N] {
		self.as_bytes()
	}
}

// No explicit Drop: `buf`'s Drop zeroizes and unlocks. Kept as a comment so
// the contract stays visible at the type that users actually hold.

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn new_stores_data() {
		let data = [0xAAu8; 32];
		let key = LockedKey::new(&data).expect("alloc_locked failed");
		assert_eq!(key.as_bytes(), &data);
	}

	#[test]
	fn different_values_roundtrip() {
		let mut data = [0u8; 32];
		for (i, b) in data.iter_mut().enumerate() {
			*b = i as u8;
		}
		let key = LockedKey::new(&data).expect("alloc_locked failed");
		assert_eq!(key.as_bytes(), &data);
	}

	#[test]
	fn zero_filled_roundtrip() {
		let data = [0u8; 16];
		let key = LockedKey::new(&data).expect("alloc_locked failed");
		assert_eq!(key.as_bytes(), &data);
	}

	#[test]
	fn single_byte_key() {
		let key = LockedKey::new(&[42u8]).expect("alloc_locked failed");
		assert_eq!(key.as_bytes(), &[42u8]);
	}

	#[test]
	fn large_key_64_bytes() {
		let data = [0x7Fu8; 64];
		let key = LockedKey::new(&data).expect("alloc_locked failed");
		assert_eq!(key.as_bytes(), &data);
	}

	#[test]
	fn drop_does_not_crash() {
		let data = [0u8; 32];
		let key = LockedKey::new(&data).expect("alloc_locked failed");
		drop(key);
		// If we reach here without segfault, the OS-level munlock+munmap /
		// VirtualUnlock+VirtualFree worked.
	}

	#[test]
	fn multiple_keys_independent() {
		let a = LockedKey::new(&[1u8; 32]).expect("alloc_locked failed");
		let b = LockedKey::new(&[2u8; 32]).expect("alloc_locked failed");
		assert_eq!(a.as_bytes(), &[1u8; 32]);
		assert_eq!(b.as_bytes(), &[2u8; 32]);
		drop(a);
		assert_eq!(b.as_bytes(), &[2u8; 32]);
	}

	#[test]
	fn clone_keeps_equal_value_but_distinct_page() {
		let a = LockedKey::new(&[7u8; 32]).expect("alloc_locked failed");
		let b = a.clone();
		assert_eq!(a.as_bytes(), b.as_bytes());
		assert!(!std::ptr::eq(a.as_bytes().as_ptr(), b.as_bytes().as_ptr()));
	}
}
