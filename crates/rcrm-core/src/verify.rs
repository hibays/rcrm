// verify.rs — the ONE pass that checks file headers against a keyring.
//
// Every caller (CLI, flutter bridge, examples, perf probes) used to hand-roll
// `File::open` + `read_file_header_any_key` in its own loop. That is not just
// duplication: the I/O shape matters. Overlapping reads win on flash and lose
// badly on a spinning disk, so the strategy lives here and every consumer
// gets the same answer without having to know how to ask.

use std::path::{Path, PathBuf};

use crate::crypt::Manager;

/// Which I/O shape fits the storage holding the library.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScanStrategy {
	/// One reader, in storage order: inode on Unix, MFT record on Windows —
	/// required on spinning disks.
	Sequential,
	/// A bounded worker pool — flash has no seek cost to thrash.
	Parallel,
}

impl ScanStrategy {
	/// Conservative across every path: one spinning volume makes the whole
	/// library sequential, since a single strategy is applied to all files.
	/// Callers pass their directory roots (deduplicated), not every file.
	#[must_use]
	pub fn detect_for_paths<'a>(paths: impl IntoIterator<Item = &'a Path>) -> Self {
		match std::env::var("RCRM_SEQUENTIAL_SCAN")
			.unwrap_or_default()
			.to_ascii_lowercase()
			.as_str()
		{
			"1" | "true" | "yes" => return Self::Sequential,
			"0" | "false" | "no" => return Self::Parallel,
			_ => {}
		}
		let mut paths = paths.into_iter().peekable();
		if paths.peek().is_some() {
			if paths.any(|p| has_rotational_disk_for(Some(p))) {
				return Self::Sequential;
			}
			Self::Parallel
		} else if has_rotational_disk_for(None) {
			Self::Sequential
		} else {
			Self::Parallel
		}
	}
}

/// Windows volume root (`D:\`) for a path, so the seek-penalty query targets
/// the disk that actually holds the library rather than the system drive.
#[cfg(target_os = "windows")]
fn volume_for_path(path: &Path) -> Option<String> {
	use std::os::windows::ffi::OsStrExt;
	unsafe extern "system" {
		fn GetVolumePathNameW(
			lpFileName: *const u16,
			lpszVolumePathName: *mut u16,
			cchBufferLength: u32,
		) -> i32;
	}
	let wide: Vec<u16> = path
		.as_os_str()
		.encode_wide()
		.chain(std::iter::once(0))
		.collect();
	let mut buf = [0u16; 260];
	// SAFETY: `wide` is NUL-terminated; `buf` is a writable 260-element
	// array and its length is passed as cchBufferLength.
	let ok = unsafe { GetVolumePathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
	if ok == 0 {
		return None;
	}
	let root = String::from_utf16_lossy(&buf);
	let end = root.find('\0').unwrap_or(root.len());
	Some(root[..end].trim_end_matches('\\').to_string())
}

/// True when the volume holding `path` (or, if unknown, the system volume) is
/// rotational.
fn has_rotational_disk_for(path: Option<&Path>) -> bool {
	#[cfg(target_os = "linux")]
	{
		use std::os::unix::fs::MetadataExt;
		if let Some(path) = path
			&& let Ok(meta) = std::fs::metadata(path)
		{
			let dev = meta.dev();
			// Linux encodes the kernel dev_t as major/minor; these are the
			// same bit splits used by the `major`/`minor` macros.
			let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
			let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
			let key = format!("{major}:{minor}");
			let rotational = std::fs::read_dir("/sys/class/block")
				.ok()
				.and_then(|entries| {
					entries.flatten().find(|e| {
						std::fs::read_to_string(e.path().join("dev")).is_ok_and(|v| v.trim() == key)
					})
				})
				.and_then(|entry| {
					std::fs::read_to_string(entry.path().join("queue/rotational")).ok()
				});
			if let Some(v) = rotational {
				return v.trim() == "1";
			}
		}
		// Fall back to "any local rotating disk" when the path is on a mount
		// sysfs cannot map (network, FUSE, loop): conservative, may be slow.
		// `/sys/block` also lists loop/ram devices and, in containers, no real
		// disk at all. Skip the virtual ones so a loop-mounted library does not
		// force the slow path.
		let Ok(entries) = std::fs::read_dir("/sys/block") else {
			return false;
		};
		for entry in entries.flatten() {
			let name = entry.file_name();
			let name = name.to_string_lossy();
			if name.starts_with("loop") || name.starts_with("ram") || name.starts_with("dm-") {
				continue;
			}
			if let Ok(v) = std::fs::read_to_string(entry.path().join("queue/rotational"))
				&& v.trim() == "1"
			{
				return true;
			}
		}
		false
	}
	#[cfg(target_os = "windows")]
	{
		// IOCTL_STORAGE_QUERY_PROPERTY(StorageDeviceSeekPenaltyProperty) on
		// the system volume. `DRIVE_FIXED` alone would report HDD and SSD
		// alike; `IncursSeekPenalty` is the OS's own answer.
		use std::ffi::c_void;
		unsafe extern "system" {
			fn CreateFileW(
				lpFileName: *const u16,
				dwDesiredAccess: u32,
				dwShareMode: u32,
				lpSecurityAttributes: *const c_void,
				dwCreationDisposition: u32,
				dwFlagsAndAttributes: u32,
				hTemplateFile: *mut c_void,
			) -> *mut c_void;
			fn DeviceIoControl(
				hDevice: *mut c_void,
				dwIoControlCode: u32,
				lpInBuffer: *const c_void,
				nInBufferSize: u32,
				lpOutBuffer: *mut c_void,
				nOutBufferSize: u32,
				lpBytesReturned: *mut u32,
				lpOverlapped: *mut c_void,
			) -> i32;
			fn CloseHandle(hObject: *mut c_void) -> i32;
		}
		let Some(volume) = path.and_then(volume_for_path) else {
			// A library path we cannot resolve must not fall back to probing
			// C: — that is the exact misclassification this API exists to
			// avoid. Default to the safe strategy (sequential): slower on an
			// all-flash box, but correct when the media is on a spinning disk.
			return true;
		};
		let device = format!("\\\\.\\{}", volume.trim_end_matches('\\'));
		let device: Vec<u16> = device.encode_utf16().chain(std::iter::once(0)).collect();
		// SAFETY: `device` is a NUL-terminated UTF-16 string; `query` is a
		// two-u32 STORAGE_PROPERTY_QUERY; `out` is a 24-byte writable buffer
		// sized for DEVICE_SEEK_PENALTY_DESCRIPTOR. The handle is always
		// closed and only used by the IOCTL before that.
		unsafe {
			// OPEN_EXISTING == 3; FILE_SHARE_READ|FILE_SHARE_WRITE keeps the
			// query from failing just because the volume is in use.
			let h = CreateFileW(
				device.as_ptr(),
				0,
				3,
				std::ptr::null(),
				3,
				0,
				std::ptr::null_mut(),
			);
			if h as isize == -1 {
				return false;
			}
			const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D1400;
			// STORAGE_PROPERTY_QUERY is 12 bytes: PropertyId(4) + QueryType(4)
			// + AdditionalParameters(1, padded). An 8-byte input makes the
			// IOCTL fail with ERROR_BAD_LENGTH on real Windows.
			let mut query = [0u8; 12];
			query[..4].copy_from_slice(&7u32.to_ne_bytes()); // StorageDeviceSeekPenaltyProperty
			let mut out = [0u8; 24]; // DEVICE_SEEK_PENALTY_DESCRIPTOR
			let mut returned = 0u32;
			let ok = DeviceIoControl(
				h,
				IOCTL_STORAGE_QUERY_PROPERTY,
				query.as_ptr().cast(),
				query.len() as u32,
				out.as_mut_ptr().cast(),
				out.len() as u32,
				&mut returned,
				std::ptr::null_mut(),
			);
			CloseHandle(h);
			// Version(4) + Size(4), then IncursSeekPenalty at byte 8. A short
			// reply means the driver did not answer — default to flash.
			ok != 0 && returned >= 9 && out[8] != 0
		}
	}
	#[cfg(not(any(target_os = "linux", target_os = "windows")))]
	{
		// Mobile storage (Android target_os is "android") is UFS/eMMC and
		// macOS ships NVMe: no seek penalty, so the library path is not
		// consulted here. The parameter is used on Linux/Windows only.
		let _ = path;
		false
	}
}

/// Order paths by physical location so the sequential pass does not bounce
/// the head. Call this ONCE, on the stable set of files, before the first
/// verification round — the CLI retries with additional passwords and the
/// GUI bridge caches its locked set across attempts, so re-sorting inside
/// `verify_files` would pay for 1.5k `stat` calls on every round for no gain.
#[cfg(unix)]
pub fn sort_by_physical_order(paths: &mut [PathBuf]) {
	use std::os::unix::fs::MetadataExt;
	// `sort_by_key` calls the key function on EVERY comparison (~n·log n
	// stats for 1.5k files). `sort_by_cached_key` computes each key exactly
	// once, which is the whole point of doing this expensive probe at all.
	paths.sort_by_cached_key(|p| {
		std::fs::metadata(p)
			.map(|m| (m.dev(), m.ino()))
			.unwrap_or((u64::MAX, u64::MAX))
	});
}

/// Windows physical order: NTFS exposes each file's MFT record number via
/// `GetFileInformationByHandle` (`nFileIndexHigh/Low`). Unlike the Unix inode
/// heuristic this is the actual on-disk record number, so reading files in
/// this order keeps the head moving forward on a spinning disk. The volume
/// serial is part of the key because record numbers are only unique per
/// volume and the library may span several drives.
#[cfg(target_os = "windows")]
pub fn sort_by_physical_order(paths: &mut [PathBuf]) {
	use std::ffi::{OsStr, c_void};
	use std::os::windows::ffi::OsStrExt;
	use std::path::Path;

	#[repr(C)]
	#[derive(Default)]
	struct ByHandleFileInformation {
		file_attributes: u32,
		creation_time: [u32; 2],
		last_access_time: [u32; 2],
		last_write_time: [u32; 2],
		volume_serial_number: u32,
		file_size_high: u32,
		file_size_low: u32,
		number_of_links: u32,
		file_index_high: u32,
		file_index_low: u32,
	}

	unsafe extern "system" {
		fn CreateFileW(
			lpFileName: *const u16,
			dwDesiredAccess: u32,
			dwShareMode: u32,
			lpSecurityAttributes: *const c_void,
			dwCreationDisposition: u32,
			dwFlagsAndAttributes: u32,
			hTemplateFile: *mut c_void,
		) -> *mut c_void;
		fn GetFileInformationByHandle(
			hFile: *mut c_void,
			lpFileInformation: *mut ByHandleFileInformation,
		) -> i32;
		fn CloseHandle(hObject: *mut c_void) -> i32;
	}

	fn physical_key(path: &Path) -> Option<(u32, u64)> {
		let wide: Vec<u16> = OsStr::new(path)
			.encode_wide()
			.chain(std::iter::once(0))
			.collect();
		// SAFETY: `wide` is NUL-terminated; `info` is a correctly laid-out
		// BY_HANDLE_FILE_INFORMATION out-param; the handle is always closed
		// and used only for this query.
		unsafe {
			// Query-only access; share everything so an in-use library file
			// can still be ordered. OPEN_EXISTING == 3.
			let h = CreateFileW(
				wide.as_ptr(),
				0,
				1 | 2 | 4, // FILE_SHARE_READ | WRITE | DELETE
				std::ptr::null(),
				3,
				0,
				std::ptr::null_mut(),
			);
			if h as isize == -1 {
				return None;
			}
			let mut info = ByHandleFileInformation::default();
			let ok = GetFileInformationByHandle(h, &mut info);
			CloseHandle(h);
			if ok == 0 {
				return None;
			}
			Some((
				info.volume_serial_number,
				((info.file_index_high as u64) << 32) | info.file_index_low as u64,
			))
		}
	}

	// Again cached: one handle per file, not one per comparison.
	paths.sort_by_cached_key(|p| physical_key(p).unwrap_or((u32::MAX, u64::MAX)));
}

/// No physical order available on non-Unix, non-Windows targets (e.g. wasm).
#[cfg(not(any(unix, target_os = "windows")))]
pub fn sort_by_physical_order(_paths: &mut [PathBuf]) {}

/// A worker's verdict. Must be `Copy` so a chunk can write it without an
/// allocation; the important part is that an I/O error stays distinct from a
/// wrong key all the way back to the caller (the CLI retries only the latter).
#[derive(Clone, Copy, PartialEq, Eq)]
enum FileVerdict {
	Verified,
	WrongKey,
	IoError,
}

/// The three possible outcomes for one file.
#[derive(Debug, Default)]
pub struct VerifyOutcome {
	/// Header matched at least one registered key.
	pub verified: u64,
	/// Wrong key (or no key yet) — these need another password attempt.
	pub locked: Vec<PathBuf>,
	/// A real I/O error, not a wrong key. Callers may warn about these but
	/// they are never retried with a different password.
	pub io_failed: Vec<PathBuf>,
}

impl VerifyOutcome {
	#[must_use]
	pub fn io_error_count(&self) -> usize {
		self.io_failed.len()
	}
}

/// Check every path's header against all keys in `manager`.
///
/// `paths` is consumed by value: a file that stays locked moves its `PathBuf`
/// into the result instead of cloning it. `progress(done, total)` fires on
/// the caller's thread (sequential) or once per joined chunk (parallel), so
/// an UI callback never sees out-of-order counts.
#[must_use]
pub fn verify_files(
	manager: &Manager,
	paths: Vec<PathBuf>,
	strategy: ScanStrategy,
	mut progress: impl FnMut(usize, usize),
) -> VerifyOutcome {
	let total = paths.len();
	progress(0, total);
	let mut out = VerifyOutcome::default();
	out.locked.reserve(total);

	let check = |fp: &PathBuf| -> Result<(), std::io::Error> {
		let mut f = std::fs::File::open(fp)?;
		manager.read_file_header_any_key(&mut f)?;
		Ok(())
	};

	if strategy == ScanStrategy::Sequential || total == 0 {
		let step = (total / 50).max(1);
		for (i, fp) in paths.into_iter().enumerate() {
			match check(&fp) {
				Ok(()) => out.verified += 1,
				Err(e) if e.kind() == std::io::ErrorKind::InvalidData => out.locked.push(fp),
				Err(_) => out.io_failed.push(fp),
			}
			let done = i + 1;
			if done % step == 0 || done == total {
				progress(done, total);
			}
			if i % 100 == 99 {
				std::thread::yield_now();
			}
		}
	} else {
		// Flash: independent opens, so a few threads overlap nicely. Chunk
		// boundaries keep progress monotonic instead of letting workers emit.
		let threads = std::thread::available_parallelism()
			.map(|n| n.get())
			.unwrap_or(1)
			.clamp(1, 8);
		let chunk = total.div_ceil(threads).max(1);
		let mut verdicts = vec![FileVerdict::IoError; total];
		std::thread::scope(|scope| {
			let mut handles = Vec::with_capacity(threads);
			for (out, part) in verdicts.chunks_mut(chunk).zip(paths.chunks(chunk)) {
				handles.push(scope.spawn(move || {
					for (slot, fp) in out.iter_mut().zip(part) {
						*slot = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
							|| match check(fp) {
								Ok(()) => FileVerdict::Verified,
								Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
									FileVerdict::WrongKey
								}
								Err(_) => FileVerdict::IoError,
							},
						))
						.unwrap_or_else(|_| {
							crate::log_error!("[verify] worker panicked while checking a file");
							FileVerdict::IoError
						});
					}
				}));
			}
			for (n, handle) in handles.into_iter().enumerate() {
				if handle.join().is_err() {
					crate::log_error!("[verify] worker thread panicked");
				}
				progress(((n + 1) * chunk).min(total), total);
			}
		});
		for (fp, verdict) in paths.into_iter().zip(verdicts) {
			match verdict {
				FileVerdict::Verified => out.verified += 1,
				FileVerdict::WrongKey => out.locked.push(fp),
				// Never retry a real I/O failure with another password; callers
				// keep these files out of `locked` and re-check them on a later
				// attempt if the I/O condition clears.
				FileVerdict::IoError => out.io_failed.push(fp),
			}
		}
	}

	out
}

#[cfg(test)]
mod tests {
	use std::path::{Path, PathBuf};
	use std::sync::atomic::{AtomicU64, Ordering};

	use crate::{Manager, is_supported_file};

	use super::{ScanStrategy, verify_files};

	static NEXT: AtomicU64 = AtomicU64::new(0);

	struct Scratch(PathBuf);

	impl Drop for Scratch {
		fn drop(&mut self) {
			let _ = std::fs::remove_dir_all(&self.0);
		}
	}

	fn scratch() -> Scratch {
		let dir = std::env::temp_dir().join(format!(
			"rcrm_verify_{}_{}",
			std::process::id(),
			NEXT.fetch_add(1, Ordering::Relaxed)
		));
		let _ = std::fs::remove_dir_all(&dir);
		std::fs::create_dir_all(&dir).unwrap();
		Scratch(dir)
	}

	fn encrypted_set(dir: &Path, n: usize) -> Vec<PathBuf> {
		let mgr = Manager::new(true, true, 2048, is_supported_file, 6, Some(b"rightpass"));
		let mut out = Vec::new();
		for i in 0..n {
			let p = dir.join(format!("clip{i}.mp4"));
			std::fs::write(&p, vec![i as u8; 512]).unwrap();
			let name = mgr.encrypt_file(&p).unwrap();
			out.push(dir.join(name));
		}
		out
	}

	/// The CLI treats only `InvalidData` as "try another password". An I/O
	/// error must stay in `io_failed` on BOTH strategies — the parallel
	/// worker used to collapse every failure into `locked`, which would have
	/// made a broken file an endless password prompt.
	#[test]
	fn io_errors_are_not_wrong_keys_in_either_strategy() {
		let scratch = scratch();
		let files = encrypted_set(&scratch.0, 4);
		let bad = scratch.0.join("a_directory");
		std::fs::create_dir(&bad).unwrap();
		let wrong = Manager::new(true, true, 2048, is_supported_file, 6, Some(b"wrongpass"));

		for strategy in [ScanStrategy::Sequential, ScanStrategy::Parallel] {
			let mut paths = files.clone();
			paths.push(bad.clone());
			let outcome = verify_files(&wrong, paths, strategy, |_, _| {});
			assert_eq!(outcome.verified, 0, "{strategy:?}");
			assert_eq!(outcome.locked.len(), 4, "{strategy:?}");
			assert_eq!(outcome.io_error_count(), 1, "{strategy:?}");
		}
	}

	#[test]
	fn progress_is_monotonic_and_ends_at_total() {
		let scratch = scratch();
		let files = encrypted_set(&scratch.0, 7);
		let right = Manager::new(true, true, 2048, is_supported_file, 6, Some(b"rightpass"));
		for strategy in [ScanStrategy::Sequential, ScanStrategy::Parallel] {
			let mut events = Vec::new();
			let outcome = verify_files(&right, files.clone(), strategy, |done, total| {
				events.push((done, total));
			});
			assert_eq!(outcome.verified, 7, "{strategy:?}");
			assert_eq!(events.first(), Some(&(0, 7)), "{strategy:?}");
			assert_eq!(events.last(), Some(&(7, 7)), "{strategy:?}");
			assert!(
				events
					.windows(2)
					.all(|w| w[0].1 <= w[1].1 && w[0].0 <= w[1].0),
				"progress must never go backwards: {events:?} ({strategy:?})"
			);
		}
	}

	#[test]
	fn empty_and_single_file_sets_are_handled() {
		let right = Manager::new(true, true, 2048, is_supported_file, 6, Some(b"rightpass"));
		for strategy in [ScanStrategy::Sequential, ScanStrategy::Parallel] {
			let mut events = Vec::new();
			let empty = verify_files(&right, Vec::new(), strategy, |d, t| events.push((d, t)));
			assert_eq!(empty.verified, 0, "{strategy:?}");
			assert!(empty.locked.is_empty() && empty.io_failed.is_empty());
			assert_eq!(events, vec![(0, 0)], "{strategy:?}");

			let scratch = scratch();
			let mut files = encrypted_set(&scratch.0, 1);
			files.push(scratch.0.join("missing.mp4")); // real I/O error
			events.clear();
			let one = verify_files(&right, files, strategy, |d, t| events.push((d, t)));
			assert_eq!(one.verified, 1, "{strategy:?}");
			assert_eq!(one.io_error_count(), 1, "{strategy:?}");
			assert_eq!(events.last(), Some(&(2, 2)), "{strategy:?}");
		}
	}

	#[test]
	fn correct_key_verifies_all_files_in_either_strategy() {
		let scratch = scratch();
		let files = encrypted_set(&scratch.0, 6);
		let right = Manager::new(true, true, 2048, is_supported_file, 6, Some(b"rightpass"));
		for strategy in [ScanStrategy::Sequential, ScanStrategy::Parallel] {
			let outcome = verify_files(&right, files.clone(), strategy, |_, _| {});
			assert_eq!(outcome.verified, files.len() as u64, "{strategy:?}");
			assert!(outcome.locked.is_empty(), "{strategy:?}");
			assert_eq!(outcome.io_error_count(), 0, "{strategy:?}");
		}
	}
}
