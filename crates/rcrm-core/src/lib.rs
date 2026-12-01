// crates/rcrm-core/src/lib.rs
// rcrm-core — Core encryption, projection, and file utilities.
// Copyleft (©) 2024-2025 hibays

mod base72;
pub mod crypt;
mod file_util;
mod locked_page;
pub mod log_level;
pub mod mem;
pub mod project;
pub mod verify;

pub use base72::b72_decode_rust as b72decode;
pub use crypt::{FileHeader, KDF_M_COST, KDF_P_COST, KDF_T_COST, Manager, key_index};
pub use file_util::{
	is_supported_file, is_valid_encrypted_file_name, resolve_ne_path_from_dir,
	resolve_ne_path_from_dir_with_progress,
};
pub use mem::LockedBuffer;
#[cfg(target_os = "linux")]
pub use mem::disable_core_dumps;
pub use project::{ProjectedFile, SessionKey};
pub use verify::{ScanStrategy, VerifyOutcome, sort_by_physical_order, verify_files};
