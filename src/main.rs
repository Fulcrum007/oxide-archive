//! =========================================================================================
//! OXIDE ARCHIVE — Multi-Format Archive Manager & Self-Healing Backup Engine
//! Author: Fulcrum007
//! Copyright (C) 2026 Fulcrum007
//! SPDX-License-Identifier: Apache-2.0
//! =========================================================================================

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![allow(non_snake_case, non_camel_case_types)]

use eframe::egui;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::env;
use std::ffi::{c_void, OsStr};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Cursor, Read, Seek, SeekFrom, Write};
use std::mem::size_of;
use std::path::{Component, Path, PathBuf};
use std::ptr::{null, null_mut};
use std::slice;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const APP_NAME: &str = "OXIDE ARCHIVE";
const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
const APP_AUTHOR: &str = "Fulcrum007";
const APP_LICENSE: &str = "Apache-2.0";
const APP_COPYRIGHT: &str = "Copyright (C) 2026 Fulcrum007";

// ============================================================================
// 1. CONSTANTS, SIGNATURES & MULTI-FORMAT ARCHIVE GEOMETRY
// ============================================================================

const MAGIC_HEADER: &[u8; 8] = b"OXIDEX03"; // v3: Zstd + LZMA2 + BLAKE3 + Cauchy RS + Metadata
const LEGACY_MAGIC_HEADER: &[u8; 8] = b"OXIDEX02";
const FOOTER_MAGIC: &[u8; 8] = b"OXIDEND2";
const RECOVERY_MAGIC: &[u8; 8] = b"OXIDREC2";
const SFX_TRAILER_MAGIC: &[u8; 8] = b"OXIDESFX";
const ENCRYPTED_MAGIC: &[u8; 8] = b"OXIDPAS2";
const LEGACY_ENCRYPTED_MAGIC: &[u8; 8] = b"OXIDPASS";

const RECOVERY_SHARD_SIZE: usize = 65536; // 64 KiB erasure granularity
const MAX_STRIPE_DATA_SHARDS: usize = 224; // k_stripe + m_stripe <= 255 in GF(2^8)
const MAX_STRIPE_PARITY_SHARDS: usize = 31;
pub const FAST_BLOCK_SIZE: usize = 2 * 1024 * 1024;    // 2 MiB: Optimal L3 cache residency & high-throughput streaming
pub const DEFAULT_BLOCK_SIZE: usize = 4 * 1024 * 1024; // 4 MiB: Balanced solid super-block
pub const ULTRA_BLOCK_SIZE: usize = 8 * 1024 * 1024;   // 8 MiB: Extended search window for LZMA2 & high-level Zstd
const DICT_CARRY_BYTES: usize = 64 * 1024; // 64 KiB trailing dictionary seed across solid blocks
const MMAP_THRESHOLD_BYTES: u64 = 256 * 1024; // Files < 256 KiB avoid kernel section/TLB shootdowns
const SECTOR_ALIGN_BYTES: usize = 4096; // 4 KiB physical sector alignment for FILE_FLAG_NO_BUFFERING
const SFX_MAX_EMBEDDED_BYTES: u64 = 1_900 * 1024 * 1024; // 1.90 GiB (strictly below Windows 4 GiB PE32+ image limit)
const SFX_PART_SPLIT_BYTES: usize = 1_900 * 1024 * 1024; // 1.90 GiB per companion .oxz.001 volume

// BlockDescriptor flag bitmask (packed into upper bit of filter byte on wire)
const BLOCK_FLAG_DICT_CARRY: u8 = 0x80;
const FILTER_ID_MASK: u8 = 0x7F;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ArchiveFormat {
    Oxz,
    Zip,
    SevenZ,
    Rar,
    Tar,
    TarGz,
    TarXz,
    TarZst,
}

impl ArchiveFormat {
    pub fn label(self) -> &'static str {
        match self {
            Self::Oxz => "OXZ High-Integrity (.oxz — Zstd/LZMA2 + BLAKE3 + RS Recovery)",
            Self::Zip => "Standard ZIP (.zip — Universal OS / Explorer Compatibility)",
            Self::SevenZ => "Standard 7-Zip (.7z — High-Ratio Solid Compatibility)",
            Self::Rar => "RAR Archive (.rar — Extract/List/Test Only, built-in UnRAR)",
            Self::Tar => "POSIX TAR (.tar — Uncompressed)",
            Self::TarGz => "Gzip TAR (.tar.gz / .tgz — Gzip Compressed)",
            Self::TarXz => "XZ TAR (.tar.xz / .txz — XZ Compressed)",
            Self::TarZst => "Zstandard TAR (.tar.zst / .tzst — Zstandard Compressed)",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::Oxz => "oxz",
            Self::Zip => "zip",
            Self::SevenZ => "7z",
            Self::Rar => "rar",
            Self::Tar => "tar",
            Self::TarGz => "tar.gz",
            Self::TarXz => "tar.xz",
            Self::TarZst => "tar.zst",
        }
    }

    pub fn is_tar(self) -> bool {
        matches!(self, Self::Tar | Self::TarGz | Self::TarXz | Self::TarZst)
    }

    pub fn supports_encryption(self) -> bool {
        matches!(self, Self::Oxz | Self::Zip | Self::SevenZ)
    }

    pub fn detect_from_path(path: &Path) -> Self {
        let mut name_lc = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if let Some(dot_pos) = name_lc.rfind('.') {
            if !name_lc[dot_pos + 1..].is_empty() && name_lc[dot_pos + 1..].chars().all(|c| c.is_ascii_digit()) {
                name_lc.truncate(dot_pos);
            }
        }
        if name_lc.ends_with(".tar.gz") || name_lc.ends_with(".tgz") {
            Self::TarGz
        } else if name_lc.ends_with(".tar.xz") || name_lc.ends_with(".txz") {
            Self::TarXz
        } else if name_lc.ends_with(".tar.zst") || name_lc.ends_with(".tzst") {
            Self::TarZst
        } else if name_lc.ends_with(".tar") {
            Self::Tar
        } else if name_lc.ends_with(".zip") {
            Self::Zip
        } else if name_lc.ends_with(".7z") {
            Self::SevenZ
        } else if name_lc.ends_with(".rar") {
            Self::Rar
        } else {
            Self::Oxz
        }
    }
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TransformFilter {
    Raw = 0,
    BcjX86 = 1,
    Delta8 = 2,
}

impl TransformFilter {
    #[inline(always)]
    pub fn from_wire(v: u8) -> io::Result<(Self, bool)> {
        let has_dict = (v & BLOCK_FLAG_DICT_CARRY) != 0;
        let flt = match v & FILTER_ID_MASK {
            0 => Self::Raw,
            1 => Self::BcjX86,
            2 => Self::Delta8,
            _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "Invalid transform filter ID")),
        };
        Ok((flt, has_dict))
    }

    #[inline(always)]
    pub fn to_wire(self, has_dict_carry: bool) -> u8 {
        (self as u8) | if has_dict_carry { BLOCK_FLAG_DICT_CARRY } else { 0 }
    }
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CodecId {
    Store = 0,
    Zstd = 1,
    Lzma2 = 2,
}

impl CodecId {
    #[inline(always)]
    pub fn from_u8(v: u8) -> io::Result<Self> {
        match v {
            0 => Ok(Self::Store),
            1 => Ok(Self::Zstd),
            2 => Ok(Self::Lzma2),
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "Unsupported OXZ codec identifier")),
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CompressionPreset {
    Store,
    FastZstd,
    BalancedZstd,
    UltraHybridRace,
}

impl CompressionPreset {
    pub fn label(self) -> &'static str {
        match self {
            Self::Store => "Store (No compression — 4 MiB blocks)",
            Self::FastZstd => "Fast (Zstd Level 3 — 2 MiB L3-Cache Blocks)",
            Self::BalancedZstd => "Balanced (Zstd Level 9 — 4 MiB Super-Blocks + 64K Dict)",
            Self::UltraHybridRace => "Ultra (Zstd level 15 vs LZMA2 — 8 MiB blocks)",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::Store => "store",
            Self::FastZstd => "fast",
            Self::BalancedZstd => "balanced",
            Self::UltraHybridRace => "ultra",
        }
    }

    #[inline(always)]
    pub fn block_size(self) -> usize {
        match self {
            Self::Store => DEFAULT_BLOCK_SIZE,
            Self::FastZstd => FAST_BLOCK_SIZE,
            Self::BalancedZstd => DEFAULT_BLOCK_SIZE,
            Self::UltraHybridRace => ULTRA_BLOCK_SIZE,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VolumeSplitOption {
    SingleFile,
    Mb100,
    Mb700,
    Mb4096,
    SelfExtractingExe,
}

impl VolumeSplitOption {
    pub fn label(self) -> &'static str {
        match self {
            Self::SingleFile => "Single Archive File",
            Self::Mb100 => "100 MB Split Series (.oxz.001...)",
            Self::Mb700 => "700 MB CD-R Series (.oxz.001...)",
            Self::Mb4096 => "4,096 MB FAT32 Series (.oxz.001...)",
            Self::SelfExtractingExe => "Self-Extracting Binary (.exe)",
        }
    }

    pub fn max_bytes(self) -> Option<u64> {
        match self {
            Self::SingleFile | Self::SelfExtractingExe => None,
            Self::Mb100 => Some(100 * 1024 * 1024),
            Self::Mb700 => Some(700 * 1024 * 1024),
            Self::Mb4096 => Some(4096 * 1024 * 1024),
        }
    }

    pub fn is_sfx(self) -> bool {
        self == Self::SelfExtractingExe
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RecoveryRedundancy {
    None,
    Percent3,
    Percent5,
    Percent10,
}

impl RecoveryRedundancy {
    pub fn label(self) -> &'static str {
        match self {
            Self::None => "None (0% Parity Overhead)",
            Self::Percent3 => "3% Reed-Solomon FEC (Bit-Rot Defense)",
            Self::Percent5 => "5% Reed-Solomon FEC (Recommended)",
            Self::Percent10 => "10% Reed-Solomon FEC (Maximum Repair)",
        }
    }

    pub fn percentage(self) -> usize {
        match self {
            Self::None => 0,
            Self::Percent3 => 3,
            Self::Percent5 => 5,
            Self::Percent10 => 10,
        }
    }
}

// ============================================================================
// 2. HARDWARE TOPOLOGY PROBING & WIN32 COM NATIVE DIALOGS
// ============================================================================

pub const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
pub const IOCTL_DISK_GET_DRIVE_GEOMETRY_EX: u32 = 0x0007_00A0;
pub const STORAGE_DEVICE_PROPERTY: u32 = 0;
pub const STORAGE_ADAPTER_PROPERTY: u32 = 1;
pub const STORAGE_DEVICE_SEEK_PENALTY_PROPERTY: u32 = 7;
pub const STORAGE_DEVICE_TRIM_PROPERTY: u32 = 8;
pub const PROPERTY_STANDARD_QUERY: u32 = 0;
pub const BUS_TYPE_USB: u32 = 7;
pub const BUS_TYPE_SD: u32 = 12;
pub const BUS_TYPE_MMC: u32 = 13;
pub const BUS_TYPE_NVME: u32 = 17;
pub const BUS_TYPE_SCM: u32 = 18;
pub const BUS_TYPE_UFS: u32 = 19;
pub const DRIVE_REMOVABLE: u32 = 2;
pub const DRIVE_REMOTE: u32 = 4;
pub const DRIVE_CDROM: u32 = 5;
pub const DRIVE_RAMDISK: u32 = 6;
pub const PAGE_READONLY: u32 = 0x02;
pub const FILE_MAP_READ: u32 = 0x0004;
pub const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
pub const FILE_FLAG_NO_BUFFERING: u32 = 0x2000_0000;
pub const FILE_FLAG_WRITE_THROUGH: u32 = 0x8000_0000;
pub const DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2: isize = -4;

#[repr(C)]
struct STORAGE_PROPERTY_QUERY {
    property_id: u32,
    query_type: u32,
    additional_parameters: [u8; 4],
}

#[repr(C)]
struct STORAGE_DEVICE_DESCRIPTOR_HEADER {
    version: u32,
    size: u32,
    device_type: u8,
    device_type_modifier: u8,
    removable_media: u8,
    command_queueing: u8,
    vendor_id_offset: u32,
    product_id_offset: u32,
    product_revision_offset: u32,
    serial_number_offset: u32,
    bus_type: u32,
    raw_properties_length: u32,
}

#[repr(C)]
struct STORAGE_ADAPTER_DESCRIPTOR {
    version: u32,
    size: u32,
    max_transfer_length: u32,
    max_physical_pages: u32,
    alignment_mask: u32,
    adapter_uses_pio: u8,
    adapter_scans_down: u8,
    command_queueing: u8,
    accelerated_transfer: u8,
    bus_type: u8,
    bus_major_version: u16,
    bus_minor_version: u16,
    srb_type: u8,
    address_type: u8,
}

#[repr(C)]
struct DEVICE_SEEK_PENALTY_DESCRIPTOR {
    version: u32,
    size: u32,
    incurs_seek_penalty: u8,
}

#[repr(C)]
struct DEVICE_TRIM_DESCRIPTOR {
    version: u32,
    size: u32,
    trim_enabled: u8,
}

#[repr(C)]
struct DISK_GEOMETRY_EX_PARTIAL {
    cylinders: i64,
    media_type: u32,
    tracks_per_cylinder: u32,
    sectors_per_track: u32,
    bytes_per_sector: u32,
    disk_size: i64,
}

#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
struct GUID {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[cfg(windows)]
#[repr(C)]
struct COMDLG_FILTERSPEC {
    pszName: *const u16,
    pszSpec: *const u16,
}

#[cfg(windows)]
#[repr(C)]
struct IFileOpenDialog {
    lpVtbl: *const IFileOpenDialogVtbl,
}

#[cfg(windows)]
#[repr(C)]
struct IFileOpenDialogVtbl {
    QueryInterface: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> i32,
    AddRef: unsafe extern "system" fn(*mut c_void) -> u32,
    Release: unsafe extern "system" fn(*mut c_void) -> u32,
    Show: unsafe extern "system" fn(*mut c_void, isize) -> i32,
    SetFileTypes: unsafe extern "system" fn(*mut c_void, u32, *const COMDLG_FILTERSPEC) -> i32,
    SetFileTypeIndex: unsafe extern "system" fn(*mut c_void, u32) -> i32,
    GetFileTypeIndex: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
    Advise: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut u32) -> i32,
    Unadvise: unsafe extern "system" fn(*mut c_void, u32) -> i32,
    SetOptions: unsafe extern "system" fn(*mut c_void, u32) -> i32,
    GetOptions: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
    SetDefaultFolder: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
    SetFolder: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
    GetFolder: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
    GetCurrentSelection: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
    SetFileName: unsafe extern "system" fn(*mut c_void, *const u16) -> i32,
    GetFileName: unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> i32,
    SetTitle: unsafe extern "system" fn(*mut c_void, *const u16) -> i32,
    SetOkButtonLabel: unsafe extern "system" fn(*mut c_void, *const u16) -> i32,
    SetFileNameLabel: unsafe extern "system" fn(*mut c_void, *const u16) -> i32,
    GetResult: unsafe extern "system" fn(*mut c_void, *mut *mut IShellItem) -> i32,
    AddPlace: unsafe extern "system" fn(*mut c_void, *mut c_void, u32) -> i32,
    SetDefaultExtension: unsafe extern "system" fn(*mut c_void, *const u16) -> i32,
    Close: unsafe extern "system" fn(*mut c_void, i32) -> i32,
    SetClientGuid: unsafe extern "system" fn(*mut c_void, *const GUID) -> i32,
    ClearClientData: unsafe extern "system" fn(*mut c_void) -> i32,
    SetFilter: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32,
    GetResults: unsafe extern "system" fn(*mut c_void, *mut *mut IShellItemArray) -> i32,
    GetSelectedItems: unsafe extern "system" fn(*mut c_void, *mut *mut IShellItemArray) -> i32,
}

#[cfg(windows)]
#[repr(C)]
struct IShellItemArray {
    lpVtbl: *const IShellItemArrayVtbl,
}

#[cfg(windows)]
#[repr(C)]
struct IShellItemArrayVtbl {
    QueryInterface: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> i32,
    AddRef: unsafe extern "system" fn(*mut c_void) -> u32,
    Release: unsafe extern "system" fn(*mut c_void) -> u32,
    BindToHandler: unsafe extern "system" fn(*mut c_void, *mut c_void, *const GUID, *const GUID, *mut *mut c_void) -> i32,
    GetPropertyStore: unsafe extern "system" fn(*mut c_void, u32, *const GUID, *mut *mut c_void) -> i32,
    GetPropertyDescriptionList: unsafe extern "system" fn(*mut c_void, *const c_void, *const GUID, *mut *mut c_void) -> i32,
    GetAttributes: unsafe extern "system" fn(*mut c_void, u32, u32, *mut u32) -> i32,
    GetCount: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32,
    GetItemAt: unsafe extern "system" fn(*mut c_void, u32, *mut *mut IShellItem) -> i32,
    EnumItems: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32,
}

#[cfg(windows)]
#[repr(C)]
struct IShellItem {
    lpVtbl: *const IShellItemVtbl,
}

#[cfg(windows)]
#[repr(C)]
struct IShellItemVtbl {
    QueryInterface: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> i32,
    AddRef: unsafe extern "system" fn(*mut c_void) -> u32,
    Release: unsafe extern "system" fn(*mut c_void) -> u32,
    BindToHandler: unsafe extern "system" fn(*mut c_void, *mut c_void, *const GUID, *const GUID, *mut *mut c_void) -> i32,
    GetParent: unsafe extern "system" fn(*mut c_void, *mut *mut IShellItem) -> i32,
    GetDisplayName: unsafe extern "system" fn(*mut c_void, u32, *mut *mut u16) -> i32,
    GetAttributes: unsafe extern "system" fn(*mut c_void, u32, *mut u32) -> i32,
    Compare: unsafe extern "system" fn(*mut c_void, *mut IShellItem, u32, *mut i32) -> i32,
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn CreateFileW(
        lpFileName: *const u16,
        dwDesiredAccess: u32,
        dwShareMode: u32,
        lpSecurityAttributes: *const c_void,
        dwCreationDisposition: u32,
        dwFlagsAndAttributes: u32,
        hTemplateFile: isize,
    ) -> isize;
    fn CloseHandle(hObject: isize) -> i32;
    fn DeviceIoControl(
        hDevice: isize,
        dwIoControlCode: u32,
        lpInBuffer: *const c_void,
        nInBufferSize: u32,
        lpOutBuffer: *mut c_void,
        nOutBufferSize: u32,
        lpBytesReturned: *mut u32,
        lpOverlapped: *mut c_void,
    ) -> i32;
    fn GetVolumePathNameW(lpszFileName: *const u16, lpszVolumePathName: *mut u16, cchBufferLength: u32) -> i32;
    fn GetDriveTypeW(lpRootPathName: *const u16) -> u32;
    fn CreateFileMappingW(hFile: isize, lpAttributes: *const c_void, flProtect: u32, dwMaxSizeHigh: u32, dwMaxSizeLow: u32, lpName: *const u16) -> isize;
    fn MapViewOfFile(hMapping: isize, dwDesiredAccess: u32, dwOffsetHigh: u32, dwOffsetLow: u32, dwBytesToMap: usize) -> *const c_void;
    fn UnmapViewOfFile(lpBaseAddress: *const c_void) -> i32;
    fn SetUnhandledExceptionFilter(lpTopLevelExceptionFilter: Option<unsafe extern "system" fn(*mut c_void) -> i32>) -> *mut c_void;
    fn VirtualAlloc(lpAddress: *mut c_void, dwSize: usize, flAllocationType: u32, flProtect: u32) -> *mut c_void;
    fn VirtualFree(lpAddress: *mut c_void, dwSize: usize, dwFreeType: u32) -> i32;
    fn SetThreadExecutionState(esFlags: u32) -> u32;
    fn GetCurrentProcessId() -> u32;
}

#[cfg(windows)]
#[link(name = "user32")]
extern "system" {
    fn SetProcessDpiAwarenessContext(value: isize) -> i32;
    fn GetActiveWindow() -> isize;
    fn MessageBoxW(hWnd: isize, lpText: *const u16, lpCaption: *const u16, uType: u32) -> i32;
    fn EnumWindows(lpEnumFunc: unsafe extern "system" fn(isize, isize) -> i32, lParam: isize) -> i32;
    fn GetWindowThreadProcessId(hWnd: isize, lpdwProcessId: *mut u32) -> u32;
    fn IsWindowVisible(hWnd: isize) -> i32;
}

#[cfg(windows)]
#[link(name = "ole32")]
extern "system" {
    fn CoInitializeEx(pvReserved: *mut c_void, dwCoInit: u32) -> i32;
    fn CoUninitialize();
    fn CoCreateInstance(rclsid: *const GUID, pUnkOuter: *mut c_void, dwClsContext: u32, riid: *const GUID, ppv: *mut *mut c_void) -> i32;
    fn CoTaskMemFree(pv: *mut c_void);
}

#[cfg(windows)]
#[link(name = "bcrypt")]
extern "system" {
    fn BCryptGenRandom(hAlgorithm: isize, pbBuffer: *mut u8, cbBuffer: u32, dwFlags: u32) -> i32;
}


// ---------------------------------------------------------------------------
// WINDOWS 11 TASKBAR PROGRESS & POWER/SLEEP GOVERNANCE (ITaskbarList3)
// ---------------------------------------------------------------------------

#[cfg(windows)]
const CLSID_TASKBAR_LIST: GUID = GUID {
    data1: 0x56FD_F344,
    data2: 0xFD6D,
    data3: 0x11D0,
    data4: [0x95, 0x8A, 0x00, 0x60, 0x97, 0xC9, 0xA0, 0x90],
};

#[cfg(windows)]
const IID_ITASKBAR_LIST3: GUID = GUID {
    data1: 0xEA1A_FB91,
    data2: 0x9E28,
    data3: 0x4B86,
    data4: [0x90, 0xE9, 0x9E, 0x9F, 0x8A, 0x5E, 0xEF, 0xAF],
};

pub const TBPF_NOPROGRESS: i32 = 0x0000_0000;
pub const TBPF_INDETERMINATE: i32 = 0x0000_0001;
pub const TBPF_NORMAL: i32 = 0x0000_0002;
pub const TBPF_ERROR: i32 = 0x0000_0004;
pub const TBPF_PAUSED: i32 = 0x0000_0008;

pub const ES_CONTINUOUS: u32 = 0x8000_0000;
pub const ES_SYSTEM_REQUIRED: u32 = 0x0000_0001;
pub const ES_AWAYMODE_REQUIRED: u32 = 0x0000_0040;

#[cfg(windows)]
#[repr(C)]
struct ITaskbarList3Vtbl {
    QueryInterface: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> i32,
    AddRef: unsafe extern "system" fn(*mut c_void) -> u32,
    Release: unsafe extern "system" fn(*mut c_void) -> u32,
    HrInit: unsafe extern "system" fn(*mut c_void) -> i32,
    AddTab: unsafe extern "system" fn(*mut c_void, isize) -> i32,
    DeleteTab: unsafe extern "system" fn(*mut c_void, isize) -> i32,
    ActivateTab: unsafe extern "system" fn(*mut c_void, isize) -> i32,
    SetActiveAlt: unsafe extern "system" fn(*mut c_void, isize) -> i32,
    MarkFullscreenWindow: unsafe extern "system" fn(*mut c_void, isize, i32) -> i32,
    SetProgressValue: unsafe extern "system" fn(*mut c_void, isize, u64, u64) -> i32,
    SetProgressState: unsafe extern "system" fn(*mut c_void, isize, i32) -> i32,
}

#[cfg(windows)]
#[repr(C)]
struct ITaskbarList3Raw {
    lp_vtbl: *const ITaskbarList3Vtbl,
}

#[cfg(windows)]
#[repr(C)]
struct EnumHwndSearch {
    target_pid: u32,
    found_hwnd: isize,
}

#[cfg(windows)]
unsafe extern "system" fn enum_process_main_window_cb(hwnd: isize, lparam: isize) -> i32 {
    let search = &mut *(lparam as *mut EnumHwndSearch);
    let mut pid = 0u32;
    GetWindowThreadProcessId(hwnd, &mut pid);
    if pid == search.target_pid && IsWindowVisible(hwnd) != 0 {
        search.found_hwnd = hwnd;
        return 0;
    }
    1
}

#[cfg(windows)]
pub struct TaskbarProgressController {
    ptr: *mut ITaskbarList3Raw,
    hwnd: isize,
    com_initialized: bool,
}

#[cfg(windows)]
impl TaskbarProgressController {
    pub fn new() -> Self {
        unsafe {
            let hr_init = CoInitializeEx(
                null_mut(),
                0x2 | 0x4, // COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE
            );
            let com_initialized = hr_init >= 0;
            let mut obj_ptr: *mut c_void = null_mut();
            let hr = CoCreateInstance(
                &CLSID_TASKBAR_LIST,
                null_mut(),
                1, // CLSCTX_INPROC_SERVER
                &IID_ITASKBAR_LIST3,
                &mut obj_ptr,
            );
            let typed_ptr = if hr >= 0 && !obj_ptr.is_null() {
                let tb = obj_ptr.cast::<ITaskbarList3Raw>();
                let vtbl = &*(*tb).lp_vtbl;
                if (vtbl.HrInit)(obj_ptr) >= 0 {
                    tb
                } else {
                    (vtbl.Release)(obj_ptr);
                    null_mut()
                }
            } else {
                null_mut()
            };
            Self {
                ptr: typed_ptr,
                hwnd: 0,
                com_initialized,
            }
        }
    }

    fn resolve_hwnd(&mut self) -> isize {
        if self.hwnd == 0 || unsafe { IsWindowVisible(self.hwnd) == 0 } {
            unsafe {
                let mut search = EnumHwndSearch {
                    target_pid: GetCurrentProcessId(),
                    found_hwnd: 0,
                };
                EnumWindows(
                    enum_process_main_window_cb,
                    (&mut search as *mut EnumHwndSearch) as isize,
                );
                self.hwnd = search.found_hwnd;
            }
        }
        self.hwnd
    }

    pub fn set_progress(&mut self, completed: u64, total: u64, state: i32) {
        if self.ptr.is_null() {
            return;
        }
        let hwnd = self.resolve_hwnd();
        if hwnd == 0 {
            return;
        }
        unsafe {
            let vtbl = &*(*self.ptr).lp_vtbl;
            let _ = (vtbl.SetProgressState)(self.ptr.cast::<c_void>(), hwnd, state);
            if state != TBPF_NOPROGRESS && state != TBPF_INDETERMINATE && total > 0 {
                let _ = (vtbl.SetProgressValue)(
                    self.ptr.cast::<c_void>(),
                    hwnd,
                    completed.min(total),
                    total,
                );
            }
        }
    }
}

#[cfg(windows)]
impl Drop for TaskbarProgressController {
    fn drop(&mut self) {
        unsafe {
            if !self.ptr.is_null() {
                let vtbl = &*(*self.ptr).lp_vtbl;
                (vtbl.Release)(self.ptr.cast::<c_void>());
                self.ptr = null_mut();
            }
            if self.com_initialized {
                CoUninitialize();
            }
        }
    }
}

#[cfg(not(windows))]
pub struct TaskbarProgressController;

#[cfg(not(windows))]
impl TaskbarProgressController {
    pub fn new() -> Self { Self }
    pub fn set_progress(&mut self, _completed: u64, _total: u64, _state: i32) {}
}

#[inline(always)]
pub fn set_thread_sleep_inhibited(inhibited: bool) {
    #[cfg(windows)]
    unsafe {
        if inhibited {
            SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED);
        } else {
            SetThreadExecutionState(ES_CONTINUOUS);
        }
    }
    #[cfg(not(windows))]
    let _ = inhibited;
}

pub struct SleepInhibitGuard {
    active: bool,
}

impl SleepInhibitGuard {
    pub fn engage() -> Self {
        set_thread_sleep_inhibited(true);
        Self { active: true }
    }
}

impl Drop for SleepInhibitGuard {
    fn drop(&mut self) {
        if self.active {
            set_thread_sleep_inhibited(false);
            self.active = false;
        }
    }
}

/// Page-aligned (4096-byte) virtual memory buffer for `FILE_FLAG_NO_BUFFERING` I/O.
pub struct PageAlignedIoBuffer {
    ptr: *mut u8,
    capacity: usize,
    #[cfg(not(windows))]
    _backing: Vec<u128>,
}

unsafe impl Send for PageAlignedIoBuffer {}

impl PageAlignedIoBuffer {
    pub fn new(min_bytes: usize) -> io::Result<Self> {
        let aligned_cap = ((min_bytes.max(SECTOR_ALIGN_BYTES) + SECTOR_ALIGN_BYTES - 1) / SECTOR_ALIGN_BYTES) * SECTOR_ALIGN_BYTES;
        #[cfg(windows)]
        {
            const MEM_COMMIT: u32 = 0x1000;
            const MEM_RESERVE: u32 = 0x2000;
            const PAGE_READWRITE: u32 = 0x04;
            let ptr = unsafe { VirtualAlloc(null_mut(), aligned_cap, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) } as *mut u8;
            if ptr.is_null() {
                return Err(io::Error::last_os_error());
            }
            Ok(Self { ptr, capacity: aligned_cap })
        }
        #[cfg(not(windows))]
        {
            let words = (aligned_cap + SECTOR_ALIGN_BYTES + 15) / 16;
            let mut backing = vec![0u128; words];
            let raw = backing.as_mut_ptr() as usize;
            let aligned = (raw + SECTOR_ALIGN_BYTES - 1) & !(SECTOR_ALIGN_BYTES - 1);
            Ok(Self {
                ptr: aligned as *mut u8,
                capacity: aligned_cap,
                _backing: backing,
            })
        }
    }

    #[inline(always)]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { slice::from_raw_parts_mut(self.ptr, self.capacity) }
    }
}

impl Drop for PageAlignedIoBuffer {
    fn drop(&mut self) {
        #[cfg(windows)]
        if !self.ptr.is_null() {
            const MEM_RELEASE: u32 = 0x8000;
            unsafe {
                VirtualFree(self.ptr.cast(), 0, MEM_RELEASE);
            }
        }
    }
}

/// Direct Unbuffered Scatter/Gather Writer (`FILE_FLAG_NO_BUFFERING` + `FILE_FLAG_WRITE_THROUGH`).
pub struct DirectSectorGatherWriter {
    file: Option<File>,
    buffer: PageAlignedIoBuffer,
    fill: usize,
    total_logical_written: u64,
    use_unbuffered: bool,
    chunk_limit: usize,
}

impl DirectSectorGatherWriter {
    pub fn create(path: &Path, profile: &HardwareStorageProfile, expected_total_bytes: u64) -> io::Result<Self> {
        let enable_no_buf = (cfg!(windows) || cfg!(target_os = "linux"))
            && !profile.is_network_or_optical
            && profile.physical_sector_bytes <= SECTOR_ALIGN_BYTES
            && expected_total_bytes >= 32 * 1024 * 1024;
        let buf_cap = profile
            .writer_buffer_bytes
            .max(SECTOR_ALIGN_BYTES)
            .min(16 * 1024 * 1024);
        let buffer = PageAlignedIoBuffer::new(buf_cap)?;
        let chunk_limit = ((profile.pacing_chunk_bytes.max(SECTOR_ALIGN_BYTES) / SECTOR_ALIGN_BYTES) * SECTOR_ALIGN_BYTES)
            .min(buffer.capacity);
        let (file, actual_unbuffered) = match Self::open_handle(path, profile, enable_no_buf) {
            Ok(f) => (f, enable_no_buf),
            Err(_) if enable_no_buf => {
                let f = Self::open_handle(path, profile, false)?;
                (f, false)
            }
            Err(e) => return Err(e),
        };
        Ok(Self {
            file: Some(file),
            buffer,
            fill: 0,
            total_logical_written: 0,
            use_unbuffered: actual_unbuffered,
            chunk_limit,
        })
    }

    fn open_handle(path: &Path, profile: &HardwareStorageProfile, no_buffering: bool) -> io::Result<File> {
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let mut flags = 0u32;
            if no_buffering {
                flags |= FILE_FLAG_NO_BUFFERING;
            }
            if profile.use_write_through {
                flags |= FILE_FLAG_WRITE_THROUGH;
            }
            if flags != 0 {
                opts.custom_flags(flags);
            }
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            const O_DIRECT: i32 = 0x4000;
            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            const O_DIRECT: i32 = 0o40000;
            if no_buffering {
                opts.custom_flags(O_DIRECT);
            }
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        let _ = (profile, no_buffering);
        opts.open(path)
    }

    fn flush_aligned_sectors(&mut self) -> io::Result<()> {
        let aligned_len = (self.fill / SECTOR_ALIGN_BYTES) * SECTOR_ALIGN_BYTES;
        if aligned_len == 0 {
            return Ok(());
        }
        let f = self.file.as_mut().ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "Writer closed"))?;
        let mut off = 0usize;
        while off < aligned_len {
            let step = self.chunk_limit.min(aligned_len - off);
            let slice = &self.buffer.as_mut_slice()[off..off + step];
            f.write_all(slice)?;
            off += step;
        }
        let rem = self.fill - aligned_len;
        if rem > 0 {
            let sl = self.buffer.as_mut_slice();
            sl.copy_within(aligned_len..self.fill, 0);
        }
        self.fill = rem;
        Ok(())
    }

    pub fn write_vectored_slices(&mut self, slices: &[&[u8]]) -> io::Result<()> {
        for &src in slices {
            let mut cursor = src;
            while !cursor.is_empty() {
                let cap = self.buffer.capacity;
                let space = cap - self.fill;
                let take = space.min(cursor.len());
                self.buffer.as_mut_slice()[self.fill..self.fill + take].copy_from_slice(&cursor[..take]);
                self.fill += take;
                self.total_logical_written += take as u64;
                cursor = &cursor[take..];
                if self.fill >= self.chunk_limit {
                    self.flush_aligned_sectors()?;
                }
            }
        }
        Ok(())
    }

    pub fn finish(mut self) -> io::Result<u64> {
        self.flush_aligned_sectors()?;
        let tail_rem = self.fill;
        if let Some(mut f) = self.file.take() {
            if tail_rem > 0 {
                if self.use_unbuffered {
                    // Zero-reopen sector-aligned tail flush:
                    // Pad remainder to 4 KiB physical sector alignment, write via existing unbuffered handle,
                    // and truncate cleanly using set_len to prevent sharing-violation races on Windows.
                    let aligned_tail = ((tail_rem + SECTOR_ALIGN_BYTES - 1) / SECTOR_ALIGN_BYTES) * SECTOR_ALIGN_BYTES;
                    self.buffer.as_mut_slice()[tail_rem..aligned_tail].fill(0);
                    f.write_all(&self.buffer.as_mut_slice()[..aligned_tail])?;
                    f.set_len(self.total_logical_written)?;
                } else {
                    f.write_all(&self.buffer.as_mut_slice()[..tail_rem])?;
                }
            }
            f.flush()?;
        }
        self.fill = 0;
        Ok(self.total_logical_written)
    }
}

#[cfg(windows)]
unsafe extern "system" fn seh_crash_handler(exception_info: *mut c_void) -> i32 {
    use std::os::windows::ffi::OsStrExt;
    let code = if !exception_info.is_null() {
        let record_ptr = *(exception_info as *const *const u32);
        if !record_ptr.is_null() { *record_ptr } else { 0 }
    } else {
        0
    };
    let report = format!(
        "OXIDE ARCHIVE NATIVE SEH EXCEPTION\nException Code: 0x{:08X}\nCheck oxide_archive_crash.log for details.\n",
        code
    );
    let _ = fs::write("oxide_archive_crash.log", &report);
    let text_w: Vec<u16> = OsStr::new(&report).encode_wide().chain(std::iter::once(0)).collect();
    let title_w: Vec<u16> = OsStr::new("OXIDE ARCHIVE — Native Exception").encode_wide().chain(std::iter::once(0)).collect();
    MessageBoxW(0, text_w.as_ptr(), title_w.as_ptr(), 0x0000_0010 | 0x0001_0000);
    0
}

pub fn install_crash_telemetry_hook() {
    #[cfg(windows)]
    unsafe {
        SetUnhandledExceptionFilter(Some(seh_crash_handler));
    }
    std::panic::set_hook(Box::new(|info| {
        let loc = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown location".to_string());
        let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "non-string panic payload".to_string()
        };
        let report = format!(
            "OXIDE ARCHIVE FATAL PANIC\nLocation: {}\nReason: {}\n",
            loc, payload
        );
        let _ = fs::write("oxide_archive_crash.log", &report);
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            let text_w: Vec<u16> = OsStr::new(&report).encode_wide().chain(std::iter::once(0)).collect();
            let title_w: Vec<u16> = OsStr::new("OXIDE ARCHIVE — Runtime Panic").encode_wide().chain(std::iter::once(0)).collect();
            unsafe {
                MessageBoxW(0, text_w.as_ptr(), title_w.as_ptr(), 0x0000_0010 | 0x0001_0000);
            }
        }
    }));
}

#[cfg(windows)]
pub fn pick_items_win32(pick_folders: bool, allow_multi: bool, title: &str) -> Vec<PathBuf> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    const CLSID_FILE_OPEN_DIALOG: GUID = GUID {
        data1: 0xDC1C5A9C,
        data2: 0xE88A,
        data3: 0x4DDE,
        data4: [0xA5, 0xA1, 0x60, 0xF8, 0x2A, 0x20, 0xAE, 0xF7],
    };
    const IID_IFILE_OPEN_DIALOG: GUID = GUID {
        data1: 0xD57C7288,
        data2: 0xD4AD,
        data3: 0x4768,
        data4: [0xBE, 0x02, 0x9D, 0x96, 0x95, 0x32, 0xD9, 0x60],
    };
    const CLSCTX_INPROC_SERVER: u32 = 0x1;
    const COINIT_APARTMENTTHREADED: u32 = 0x2;
    const S_OK: i32 = 0;
    const S_FALSE: i32 = 1;
    const FOS_PICKFOLDERS: u32 = 0x0000_0020;
    const FOS_FORCEFILESYSTEM: u32 = 0x0000_0040;
    const FOS_ALLOWMULTISELECT: u32 = 0x0000_0200;
    const FOS_PATHMUSTEXIST: u32 = 0x0000_0800;
    const FOS_FILEMUSTEXIST: u32 = 0x0000_1000;
    const SIGDN_FILESYSPATH: u32 = 0x8005_8000;

    unsafe fn shell_item_to_path(item: *mut IShellItem) -> Option<PathBuf> {
        let mut psz_path: *mut u16 = null_mut();
        let hr = ((*(*item).lpVtbl).GetDisplayName)(item.cast(), SIGDN_FILESYSPATH, &mut psz_path);
        if hr >= 0 && !psz_path.is_null() {
            let mut len = 0usize;
            while *psz_path.add(len) != 0 {
                len += 1;
            }
            let slice = slice::from_raw_parts(psz_path, len);
            let os = std::ffi::OsString::from_wide(slice);
            CoTaskMemFree(psz_path.cast());
            Some(PathBuf::from(os))
        } else {
            None
        }
    }

    let mut out = Vec::new();
    unsafe {
        let hr_init = CoInitializeEx(null_mut(), COINIT_APARTMENTTHREADED);
        let did_init = hr_init == S_OK || hr_init == S_FALSE;
        let mut dlg_ptr: *mut c_void = null_mut();
        let hr_create = CoCreateInstance(
            &CLSID_FILE_OPEN_DIALOG,
            null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_IFILE_OPEN_DIALOG,
            &mut dlg_ptr,
        );
        if hr_create >= 0 && !dlg_ptr.is_null() {
            let dlg = dlg_ptr as *mut IFileOpenDialog;
            let mut opts = 0u32;
            ((*(*dlg).lpVtbl).GetOptions)(dlg_ptr, &mut opts);
            opts |= FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST;
            if pick_folders {
                opts |= FOS_PICKFOLDERS;
            } else {
                opts |= FOS_FILEMUSTEXIST;
            }
            if allow_multi {
                opts |= FOS_ALLOWMULTISELECT;
            }
            ((*(*dlg).lpVtbl).SetOptions)(dlg_ptr, opts);
            let title_w: Vec<u16> = OsStr::new(title).encode_wide().chain(std::iter::once(0)).collect();
            ((*(*dlg).lpVtbl).SetTitle)(dlg_ptr, title_w.as_ptr());
            let hwnd = GetActiveWindow();
            if ((*(*dlg).lpVtbl).Show)(dlg_ptr, hwnd) >= 0 {
                if allow_multi {
                    let mut arr: *mut IShellItemArray = null_mut();
                    if ((*(*dlg).lpVtbl).GetResults)(dlg_ptr, &mut arr) >= 0 && !arr.is_null() {
                        let mut count = 0u32;
                        ((*(*arr).lpVtbl).GetCount)(arr.cast(), &mut count);
                        for i in 0..count {
                            let mut item: *mut IShellItem = null_mut();
                            if ((*(*arr).lpVtbl).GetItemAt)(arr.cast(), i, &mut item) >= 0 && !item.is_null() {
                                if let Some(p) = shell_item_to_path(item) {
                                    out.push(p);
                                }
                                ((*(*item).lpVtbl).Release)(item.cast());
                            }
                        }
                        ((*(*arr).lpVtbl).Release)(arr.cast());
                    }
                } else {
                    let mut item: *mut IShellItem = null_mut();
                    if ((*(*dlg).lpVtbl).GetResult)(dlg_ptr, &mut item) >= 0 && !item.is_null() {
                        if let Some(p) = shell_item_to_path(item) {
                            out.push(p);
                        }
                        ((*(*item).lpVtbl).Release)(item.cast());
                    }
                }
            }
            ((*(*dlg).lpVtbl).Release)(dlg_ptr);
        }
        if did_init {
            CoUninitialize();
        }
    }
    out
}

#[cfg(not(windows))]
pub fn pick_items_win32(_pick_folders: bool, _allow_multi: bool, _title: &str) -> Vec<PathBuf> {
    Vec::new()
}

#[cfg(windows)]
pub struct WinHandle(pub isize);

#[cfg(windows)]
impl WinHandle {
    #[inline(always)]
    pub fn new(raw: isize) -> io::Result<Self> {
        if raw == -1 || raw == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(raw))
        }
    }
}

#[cfg(windows)]
impl Drop for WinHandle {
    fn drop(&mut self) {
        if self.0 != -1 && self.0 != 0 {
            unsafe { CloseHandle(self.0); }
        }
    }
}

#[derive(Clone, Debug)]
pub struct HardwareStorageProfile {
    pub is_usb: bool,
    pub is_spinning_hdd: bool,
    pub is_network_or_optical: bool,
    pub physical_sector_bytes: usize,
    pub max_transfer_bytes: usize,
    pub reader_threads: usize,
    pub recommended_threads: usize,
    pub use_write_through: bool,
    pub writer_buffer_bytes: usize,
    pub pacing_chunk_bytes: usize,
    pub topology_tag: String,
}

#[cfg(windows)]
fn extract_cstr_at(buf: &[u8], offset: u32) -> String {
    let off = offset as usize;
    if off == 0 || off >= buf.len() {
        return String::new();
    }
    let end = buf[off..]
        .iter()
        .position(|&b| b == 0)
        .map(|p| off + p)
        .unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[off..end]).trim().to_string()
}

pub fn probe_storage_topology(path: &Path, default_threads: usize) -> HardwareStorageProfile {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let abs_probe = if path.is_absolute() {
            path.to_path_buf()
        } else {
            env::current_dir().unwrap_or_else(|_| PathBuf::from(".")).join(path)
        };
        let wide: Vec<u16> = abs_probe.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let mut vol_root = [0u16; 260];
        if unsafe { GetVolumePathNameW(wide.as_ptr(), vol_root.as_mut_ptr(), 260) } == 0 {
            return fallback_profile(default_threads);
        }
        let drive_type = unsafe { GetDriveTypeW(vol_root.as_ptr()) };
        if drive_type == DRIVE_REMOTE || drive_type == DRIVE_CDROM {
            return HardwareStorageProfile {
                is_usb: false,
                is_spinning_hdd: true,
                is_network_or_optical: true,
                physical_sector_bytes: 4096,
                max_transfer_bytes: 512 * 1024,
                reader_threads: 2,
                recommended_threads: default_threads.min(4),
                use_write_through: false,
                writer_buffer_bytes: 4 * 1024 * 1024,
                pacing_chunk_bytes: 512 * 1024,
                topology_tag: "Network / Optical Media (4MB Coalesced Sequential Buffer)".to_string(),
            };
        }
        if drive_type == DRIVE_RAMDISK {
            return HardwareStorageProfile {
                is_usb: false,
                is_spinning_hdd: false,
                is_network_or_optical: false,
                physical_sector_bytes: 512,
                max_transfer_bytes: 16 * 1024 * 1024,
                reader_threads: (default_threads / 2).clamp(2, 8),
                recommended_threads: default_threads,
                use_write_through: false,
                writer_buffer_bytes: 16 * 1024 * 1024,
                pacing_chunk_bytes: 4 * 1024 * 1024,
                topology_tag: "RAMDisk / Virtual Memory Volume (Parallel I/O)".to_string(),
            };
        }
        let mut is_usb = drive_type == DRIVE_REMOVABLE;
        let mut bus_type = if is_usb { BUS_TYPE_USB } else { 0 };
        let mut seek_penalty: Option<bool> = None;
        let mut trim_enabled: Option<bool> = None;
        let mut command_queueing = false;
        let mut max_xfer = 1024 * 1024usize;
        let mut disk_bytes = 0u64;
        let mut sector_bytes = 512usize;
        let mut model_id = String::new();
        let root_len = vol_root.iter().position(|&c| c == 0).unwrap_or(0);
        let trimmed_len = if root_len > 0 && vol_root[root_len - 1] == b'\\' as u16 {
            root_len - 1
        } else {
            root_len
        };
        if trimmed_len > 0 {
            let mut dev_path: Vec<u16> = OsStr::new(r"\\.\").encode_wide().collect();
            dev_path.extend_from_slice(&vol_root[..trimmed_len]);
            dev_path.push(0);
            if let Ok(handle) = WinHandle::new(unsafe {
                CreateFileW(dev_path.as_ptr(), 0, 0x00000001 | 0x00000002, null(), 3, 0, 0)
            }) {
                let q_dev = STORAGE_PROPERTY_QUERY {
                    property_id: STORAGE_DEVICE_PROPERTY,
                    query_type: PROPERTY_STANDARD_QUERY,
                    additional_parameters: [0; 4],
                };
                let mut desc_buf = [0u8; 512];
                let mut ret = 0u32;
                if unsafe {
                    DeviceIoControl(
                        handle.0,
                        IOCTL_STORAGE_QUERY_PROPERTY,
                        (&q_dev as *const STORAGE_PROPERTY_QUERY).cast(),
                        size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                        desc_buf.as_mut_ptr().cast(),
                        desc_buf.len() as u32,
                        &mut ret,
                        null_mut(),
                    )
                } != 0 && (ret as usize) >= size_of::<STORAGE_DEVICE_DESCRIPTOR_HEADER>() {
                    let hdr = unsafe {
                        std::ptr::read_unaligned(desc_buf.as_ptr().cast::<STORAGE_DEVICE_DESCRIPTOR_HEADER>())
                    };
                    bus_type = hdr.bus_type;
                    if hdr.bus_type == BUS_TYPE_USB || hdr.bus_type == BUS_TYPE_SD || hdr.bus_type == BUS_TYPE_MMC {
                        is_usb = true;
                    }
                    command_queueing = hdr.command_queueing != 0;
                    let valid_len = (ret as usize).min(desc_buf.len());
                    let v = extract_cstr_at(&desc_buf[..valid_len], hdr.vendor_id_offset);
                    let p = extract_cstr_at(&desc_buf[..valid_len], hdr.product_id_offset);
                    model_id = format!("{} {}", v, p).trim().to_string();
                }
                let q_adp = STORAGE_PROPERTY_QUERY {
                    property_id: STORAGE_ADAPTER_PROPERTY,
                    query_type: PROPERTY_STANDARD_QUERY,
                    additional_parameters: [0; 4],
                };
                let mut adp_desc: STORAGE_ADAPTER_DESCRIPTOR = unsafe { std::mem::zeroed() };
                if unsafe {
                    DeviceIoControl(
                        handle.0,
                        IOCTL_STORAGE_QUERY_PROPERTY,
                        (&q_adp as *const STORAGE_PROPERTY_QUERY).cast(),
                        size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                        (&mut adp_desc as *mut STORAGE_ADAPTER_DESCRIPTOR).cast(),
                        size_of::<STORAGE_ADAPTER_DESCRIPTOR>() as u32,
                        &mut ret,
                        null_mut(),
                    )
                } != 0 && adp_desc.max_transfer_length >= 65536 {
                    max_xfer = (adp_desc.max_transfer_length as usize).min(8 * 1024 * 1024);
                }
                let q_seek = STORAGE_PROPERTY_QUERY {
                    property_id: STORAGE_DEVICE_SEEK_PENALTY_PROPERTY,
                    query_type: PROPERTY_STANDARD_QUERY,
                    additional_parameters: [0; 4],
                };
                let mut seek_desc = DEVICE_SEEK_PENALTY_DESCRIPTOR { version: 0, size: 0, incurs_seek_penalty: 0 };
                if unsafe {
                    DeviceIoControl(
                        handle.0,
                        IOCTL_STORAGE_QUERY_PROPERTY,
                        (&q_seek as *const STORAGE_PROPERTY_QUERY).cast(),
                        size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                        (&mut seek_desc as *mut DEVICE_SEEK_PENALTY_DESCRIPTOR).cast(),
                        size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>() as u32,
                        &mut ret,
                        null_mut(),
                    )
                } != 0 && (ret as usize) >= size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>() {
                    seek_penalty = Some(seek_desc.incurs_seek_penalty != 0);
                }
                let q_trim = STORAGE_PROPERTY_QUERY {
                    property_id: STORAGE_DEVICE_TRIM_PROPERTY,
                    query_type: PROPERTY_STANDARD_QUERY,
                    additional_parameters: [0; 4],
                };
                let mut trim_desc = DEVICE_TRIM_DESCRIPTOR { version: 0, size: 0, trim_enabled: 0 };
                if unsafe {
                    DeviceIoControl(
                        handle.0,
                        IOCTL_STORAGE_QUERY_PROPERTY,
                        (&q_trim as *const STORAGE_PROPERTY_QUERY).cast(),
                        size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                        (&mut trim_desc as *mut DEVICE_TRIM_DESCRIPTOR).cast(),
                        size_of::<DEVICE_TRIM_DESCRIPTOR>() as u32,
                        &mut ret,
                        null_mut(),
                    )
                } != 0 && (ret as usize) >= size_of::<DEVICE_TRIM_DESCRIPTOR>() {
                    trim_enabled = Some(trim_desc.trim_enabled != 0);
                }
                let mut geom_buf = [0u8; 64];
                if unsafe {
                    DeviceIoControl(
                        handle.0,
                        IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
                        null(),
                        0,
                        geom_buf.as_mut_ptr().cast(),
                        geom_buf.len() as u32,
                        &mut ret,
                        null_mut(),
                    )
                } != 0 && (ret as usize) >= size_of::<DISK_GEOMETRY_EX_PARTIAL>() {
                    let geom = unsafe {
                        std::ptr::read_unaligned(geom_buf.as_ptr().cast::<DISK_GEOMETRY_EX_PARTIAL>())
                    };
                    if geom.disk_size > 0 {
                        disk_bytes = geom.disk_size as u64;
                    }
                    if geom.bytes_per_sector > 0 {
                        sector_bytes = geom.bytes_per_sector as usize;
                    }
                }
            }
        }
        let model_uc = model_id.to_ascii_uppercase();
        let model_says_ssd = model_uc.contains("SSD")
            || model_uc.contains("NVME")
            || model_uc.contains("FLASH")
            || model_uc.contains("T5")
            || model_uc.contains("T7")
            || model_uc.contains("T9")
            || model_uc.contains("EXTREME")
            || model_uc.contains("SANDISK")
            || model_uc.contains("KINGSTON");
        let model_says_hdd = model_uc.contains("ELEMENTS")
            || model_uc.contains("MY PASSPORT")
            || model_uc.contains("BACKUP PLUS")
            || model_uc.contains("EXPANSION")
            || model_uc.contains("CANVIO")
            || model_uc.contains("BARRACUDA")
            || model_uc.contains("IRONWOLF")
            || (model_uc.contains("WD")
                && (model_uc.contains("EFAX") || model_uc.contains("EZAZ") || model_uc.contains("NDAS")));
        let is_hdd = if bus_type == BUS_TYPE_NVME || bus_type == BUS_TYPE_SCM || bus_type == BUS_TYPE_UFS {
            false
        } else if let Some(sp) = seek_penalty {
            sp
        } else if trim_enabled == Some(true) || model_says_ssd {
            false
        } else if model_says_hdd {
            true
        } else if is_usb {
            disk_bytes >= 900_000_000_000 && trim_enabled != Some(true)
        } else {
            false
        };
        let label_suffix = if model_id.is_empty() {
            String::new()
        } else {
            format!(" [{}]", model_id)
        };
        if is_usb && is_hdd {
            let chunk = max_xfer.min(512 * 1024);
            HardwareStorageProfile {
                is_usb: true,
                is_spinning_hdd: true,
                is_network_or_optical: false,
                physical_sector_bytes: sector_bytes,
                max_transfer_bytes: max_xfer,
                reader_threads: 1,
                recommended_threads: default_threads,
                use_write_through: true,
                writer_buffer_bytes: 2 * 1024 * 1024,
                pacing_chunk_bytes: chunk,
                topology_tag: format!("External USB 3.x HDD{} (Unbuffered I/O, {} Workers)", label_suffix, default_threads),
            }
        } else if is_usb {
            let q_readers = if command_queueing { 4 } else { 2 };
            let chunk = max_xfer.min(1024 * 1024);
            HardwareStorageProfile {
                is_usb: true,
                is_spinning_hdd: false,
                is_network_or_optical: false,
                physical_sector_bytes: sector_bytes,
                max_transfer_bytes: max_xfer,
                reader_threads: q_readers,
                recommended_threads: default_threads,
                use_write_through: !command_queueing,
                writer_buffer_bytes: 4 * 1024 * 1024,
                pacing_chunk_bytes: chunk,
                topology_tag: format!(
                    "External USB {} SSD/Flash{} ({} Readers, {} Workers)",
                    if command_queueing { "UASP" } else { "BOT" },
                    label_suffix,
                    q_readers,
                    default_threads
                ),
            }
        } else if is_hdd {
            HardwareStorageProfile {
                is_usb: false,
                is_spinning_hdd: true,
                is_network_or_optical: false,
                physical_sector_bytes: sector_bytes,
                max_transfer_bytes: max_xfer,
                reader_threads: 1,
                recommended_threads: default_threads,
                use_write_through: false,
                writer_buffer_bytes: 8 * 1024 * 1024,
                pacing_chunk_bytes: 1024 * 1024,
                topology_tag: format!("Internal SATA/SAS HDD{} (Serialized Platter I/O, {} Workers)", label_suffix, default_threads),
            }
        } else {
            let nvme_readers = (default_threads / 2).clamp(2, 8);
            HardwareStorageProfile {
                is_usb: false,
                is_spinning_hdd: false,
                is_network_or_optical: false,
                physical_sector_bytes: sector_bytes,
                max_transfer_bytes: max_xfer,
                reader_threads: nvme_readers,
                recommended_threads: default_threads,
                use_write_through: false,
                writer_buffer_bytes: 16 * 1024 * 1024,
                pacing_chunk_bytes: 4 * 1024 * 1024,
                topology_tag: format!(
                    "{}{} ({} Parallel Readers, {} Workers)",
                    if bus_type == BUS_TYPE_NVME { "NVMe PCIe SSD" } else { "Internal SSD" },
                    label_suffix,
                    nvme_readers,
                    default_threads
                ),
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        fallback_profile(default_threads)
    }
}

fn fallback_profile(default_threads: usize) -> HardwareStorageProfile {
    HardwareStorageProfile {
        is_usb: false,
        is_spinning_hdd: false,
        is_network_or_optical: false,
        physical_sector_bytes: 4096,
        max_transfer_bytes: 1024 * 1024,
        reader_threads: (default_threads / 2).clamp(1, 4),
        recommended_threads: default_threads,
        use_write_through: false,
        writer_buffer_bytes: 4 * 1024 * 1024,
        pacing_chunk_bytes: 1024 * 1024,
        topology_tag: format!("Standard Storage Bus ({} Compression Workers)", default_threads),
    }
}

#[inline]
fn open_file_sequential(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(FILE_FLAG_SEQUENTIAL_SCAN);
    }
    opts.open(path)
}

#[inline]
fn create_output_file_for_profile(path: &Path, profile: &HardwareStorageProfile) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(windows)]
    if profile.use_write_through {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(FILE_FLAG_WRITE_THROUGH);
    }
    #[cfg(not(windows))]
    let _ = profile;
    opts.open(path)
}

pub struct ReadOnlyMmap {
    #[cfg(windows)]
    mapping_handle: isize,
    view_ptr: *const u8,
    len: usize,
}

unsafe impl Send for ReadOnlyMmap {}
unsafe impl Sync for ReadOnlyMmap {}

impl ReadOnlyMmap {
    pub fn from_file(file: &File, len: usize) -> io::Result<Self> {
        if len == 0 {
            return Ok(Self {
                #[cfg(windows)]
                mapping_handle: 0,
                view_ptr: std::ptr::NonNull::dangling().as_ptr(),
                len: 0,
            });
        }
        if len > isize::MAX as usize {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "File exceeds address space slice limit"));
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            let raw_handle = file.as_raw_handle() as isize;
            let mapping_handle = unsafe { CreateFileMappingW(raw_handle, null(), PAGE_READONLY, 0, 0, null()) };
            if mapping_handle == 0 {
                return Err(io::Error::last_os_error());
            }
            let view_ptr = unsafe { MapViewOfFile(mapping_handle, FILE_MAP_READ, 0, 0, len) };
            if view_ptr.is_null() {
                let err = io::Error::last_os_error();
                unsafe { CloseHandle(mapping_handle); }
                return Err(err);
            }
            Ok(Self { mapping_handle, view_ptr: view_ptr.cast(), len })
        }
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::FileExt;
            let mut buf = vec![0u8; len];
            file.read_exact_at(&mut buf, 0)?;
            let b = buf.into_boxed_slice();
            let ptr = b.as_ptr();
            std::mem::forget(b);
            Ok(Self { view_ptr: ptr, len })
        }
    }

    #[inline(always)]
    pub fn as_slice(&self) -> &[u8] {
        if self.len == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(self.view_ptr, self.len) }
        }
    }
}

impl Drop for ReadOnlyMmap {
    fn drop(&mut self) {
        if self.len > 0 {
            #[cfg(windows)]
            unsafe {
                UnmapViewOfFile(self.view_ptr.cast());
                CloseHandle(self.mapping_handle);
            }
            #[cfg(not(windows))]
            unsafe {
                let _ = Box::from_raw(slice::from_raw_parts_mut(self.view_ptr as *mut u8, self.len));
            }
        }
    }
}

// ============================================================================
// 3. BLAKE3 CRYPTOGRAPHIC INTEGRITY & CHACHA20-BLAKE3 AEAD ENGINE
// ============================================================================

#[inline(always)]
pub fn blake3_hash(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

pub fn get_os_random_bytes(buf: &mut [u8]) -> io::Result<()> {
    #[cfg(windows)]
    {
        let status = unsafe { BCryptGenRandom(0, buf.as_mut_ptr(), buf.len() as u32, 2) };
        if status != 0 {
            return Err(io::Error::new(io::ErrorKind::Other, "BCryptGenRandom failed"));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let mut f = File::open("/dev/urandom")?;
        f.read_exact(buf)?;
        Ok(())
    }
}

/// Overwrites a byte slice with zeros using volatile writes, followed by a compiler fence.
#[inline(never)]
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Overwrites a u32 slice with zeros using volatile writes, followed by a compiler fence.
#[inline(never)]
pub fn zeroize_u32_slice(buf: &mut [u32]) {
    for b in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Secure RAII wrapper for 256-bit cryptographic keys guaranteeing volatile zeroization on drop.
pub struct ZeroizingKey(pub [u8; 32]);

impl Drop for ZeroizingKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

impl std::ops::Deref for ZeroizingKey {
    type Target = [u8; 32];
    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for ZeroizingKey {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl AsRef<[u8; 32]> for ZeroizingKey {
    #[inline(always)]
    fn as_ref(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Keyed BLAKE3 KDF with 60,000 iterated domain-separated rounds + salt hardening
pub fn derive_key_blake3(password: &[u8], salt: &[u8; 16], rounds: u32) -> ZeroizingKey {
    let mut seed_hasher = blake3::Hasher::new();
    seed_hasher.update(b"OXIDE-ARCHIVE-KDF-V2");
    seed_hasher.update(salt);
    seed_hasher.update(password);
    let mut key = *seed_hasher.finalize().as_bytes();
    for r in 0..rounds {
        let mut h = blake3::Hasher::new_keyed(&key);
        h.update(&r.to_le_bytes());
        h.update(salt);
        let next_key = *h.finalize().as_bytes();
        zeroize_bytes(&mut key);
        key = next_key;
    }
    ZeroizingKey(key)
}

#[inline(always)]
fn chacha_qr_idx(st: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    st[a] = st[a].wrapping_add(st[b]); st[d] ^= st[a]; st[d] = st[d].rotate_left(16);
    st[c] = st[c].wrapping_add(st[d]); st[b] ^= st[c]; st[b] = st[b].rotate_left(12);
    st[a] = st[a].wrapping_add(st[b]); st[d] ^= st[a]; st[d] = st[d].rotate_left(8);
    st[c] = st[c].wrapping_add(st[d]); st[b] ^= st[c]; st[b] = st[b].rotate_left(7);
}

pub fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], counter_start: u32, data: &mut [u8]) {
    let mut key_u32 = [
        u32::from_le_bytes([key[0], key[1], key[2], key[3]]),
        u32::from_le_bytes([key[4], key[5], key[6], key[7]]),
        u32::from_le_bytes([key[8], key[9], key[10], key[11]]),
        u32::from_le_bytes([key[12], key[13], key[14], key[15]]),
        u32::from_le_bytes([key[16], key[17], key[18], key[19]]),
        u32::from_le_bytes([key[20], key[21], key[22], key[23]]),
        u32::from_le_bytes([key[24], key[25], key[26], key[27]]),
        u32::from_le_bytes([key[28], key[29], key[30], key[31]]),
    ];
    let nonce_u32 = [
        u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]),
        u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]),
        u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]),
    ];
    let mut counter = counter_start;
    let mut ks = [0u8; 64];
    let mut st = [0u32; 16];
    for chunk in data.chunks_mut(64) {
        st = [
            0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
            key_u32[0], key_u32[1], key_u32[2], key_u32[3],
            key_u32[4], key_u32[5], key_u32[6], key_u32[7],
            counter, nonce_u32[0], nonce_u32[1], nonce_u32[2],
        ];
        let orig = st;
        for _ in 0..10 {
            chacha_qr_idx(&mut st, 0, 4, 8, 12);
            chacha_qr_idx(&mut st, 1, 5, 9, 13);
            chacha_qr_idx(&mut st, 2, 6, 10, 14);
            chacha_qr_idx(&mut st, 3, 7, 11, 15);
            chacha_qr_idx(&mut st, 0, 5, 10, 15);
            chacha_qr_idx(&mut st, 1, 6, 11, 12);
            chacha_qr_idx(&mut st, 2, 7, 8, 13);
            chacha_qr_idx(&mut st, 3, 4, 9, 14);
        }
        for i in 0..16 {
            ks[i * 4..i * 4 + 4].copy_from_slice(&st[i].wrapping_add(orig[i]).to_le_bytes());
        }
        for (b, &k) in chunk.iter_mut().zip(ks.iter()) {
            *b ^= k;
        }
        counter = counter.wrapping_add(1);
    }
    zeroize_u32_slice(&mut key_u32);
    zeroize_u32_slice(&mut st);
    zeroize_bytes(&mut ks);
}

pub fn chacha20_xor_slice_at(key: &[u8; 32], nonce: &[u8; 12], rel_byte_offset: u64, data: &mut [u8]) {
    if data.is_empty() {
        return;
    }
    let block_idx = rel_byte_offset / 64;
    let mut counter = 1u32.wrapping_add(block_idx as u32);
    let skip = (rel_byte_offset % 64) as usize;

    let mut key_u32 = [
        u32::from_le_bytes([key[0], key[1], key[2], key[3]]),
        u32::from_le_bytes([key[4], key[5], key[6], key[7]]),
        u32::from_le_bytes([key[8], key[9], key[10], key[11]]),
        u32::from_le_bytes([key[12], key[13], key[14], key[15]]),
        u32::from_le_bytes([key[16], key[17], key[18], key[19]]),
        u32::from_le_bytes([key[20], key[21], key[22], key[23]]),
        u32::from_le_bytes([key[24], key[25], key[26], key[27]]),
        u32::from_le_bytes([key[28], key[29], key[30], key[31]]),
    ];
    let nonce_u32 = [
        u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]),
        u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]),
        u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]),
    ];

    let mut ks = [0u8; 64];
    let mut st = [0u32; 16];
    let mut cursor = 0usize;

    if skip > 0 {
        st = [
            0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
            key_u32[0], key_u32[1], key_u32[2], key_u32[3],
            key_u32[4], key_u32[5], key_u32[6], key_u32[7],
            counter, nonce_u32[0], nonce_u32[1], nonce_u32[2],
        ];
        let orig = st;
        for _ in 0..10 {
            chacha_qr_idx(&mut st, 0, 4, 8, 12);
            chacha_qr_idx(&mut st, 1, 5, 9, 13);
            chacha_qr_idx(&mut st, 2, 6, 10, 14);
            chacha_qr_idx(&mut st, 3, 7, 11, 15);
            chacha_qr_idx(&mut st, 0, 5, 10, 15);
            chacha_qr_idx(&mut st, 1, 6, 11, 12);
            chacha_qr_idx(&mut st, 2, 7, 8, 13);
            chacha_qr_idx(&mut st, 3, 4, 9, 14);
        }
        for i in 0..16 {
            ks[i * 4..i * 4 + 4].copy_from_slice(&st[i].wrapping_add(orig[i]).to_le_bytes());
        }
        let take = (64 - skip).min(data.len());
        for j in 0..take {
            data[j] ^= ks[skip + j];
        }
        cursor += take;
        counter = counter.wrapping_add(1);
    }

    while cursor < data.len() {
        st = [
            0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
            key_u32[0], key_u32[1], key_u32[2], key_u32[3],
            key_u32[4], key_u32[5], key_u32[6], key_u32[7],
            counter, nonce_u32[0], nonce_u32[1], nonce_u32[2],
        ];
        let orig = st;
        for _ in 0..10 {
            chacha_qr_idx(&mut st, 0, 4, 8, 12);
            chacha_qr_idx(&mut st, 1, 5, 9, 13);
            chacha_qr_idx(&mut st, 2, 6, 10, 14);
            chacha_qr_idx(&mut st, 3, 7, 11, 15);
            chacha_qr_idx(&mut st, 0, 5, 10, 15);
            chacha_qr_idx(&mut st, 1, 6, 11, 12);
            chacha_qr_idx(&mut st, 2, 7, 8, 13);
            chacha_qr_idx(&mut st, 3, 4, 9, 14);
        }
        for i in 0..16 {
            ks[i * 4..i * 4 + 4].copy_from_slice(&st[i].wrapping_add(orig[i]).to_le_bytes());
        }
        let take = (data.len() - cursor).min(64);
        for j in 0..take {
            data[cursor + j] ^= ks[j];
        }
        cursor += take;
        counter = counter.wrapping_add(1);
    }

    zeroize_u32_slice(&mut key_u32);
    zeroize_u32_slice(&mut st);
    zeroize_bytes(&mut ks);
}


#[inline(never)]
fn constant_time_eq_32(a: &[u8], b: &[u8; 32]) -> bool {
    if a.len() != 32 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

// ============================================================================
// 4. INTERLEAVED CAUCHY GF(2^8) REED-SOLOMON + BLAKE3 SHARD VERIFICATION
// ============================================================================

const GF_POLY: u16 = 0x11D;

struct Gf256Tables {
    exp: [u8; 512],
    log: [u8; 256],
    mul: [[u8; 256]; 256],
}

const GF256: Gf256Tables = {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0usize;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if (x & 0x100) != 0 {
            x ^= GF_POLY;
        }
        i += 1;
    }
    let mut mul = [[0u8; 256]; 256];
    let mut a = 0usize;
    while a < 256 {
        let mut b = 0usize;
        while b < 256 {
            if a == 0 || b == 0 {
                mul[a][b] = 0;
            } else {
                let log_sum = (log[a] as usize) + (log[b] as usize);
                mul[a][b] = exp[log_sum];
            }
            b += 1;
        }
        a += 1;
    }
    Gf256Tables { exp, log, mul }
};

#[inline(always)]
fn gf_mul(a: u8, b: u8) -> u8 {
    GF256.mul[a as usize][b as usize]
}

#[inline(always)]
fn gf_inv(a: u8) -> u8 {
    debug_assert!(a != 0);
    GF256.exp[255 - (GF256.log[a as usize] as usize)]
}

#[inline(always)]
fn cauchy_coeff(row: usize, col: usize) -> u8 {
    let x = (row + 1) as u8;
    let y = (MAX_STRIPE_PARITY_SHARDS + 1 + col) as u8;
    gf_inv(x ^ y)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn gf_mul_add_slice_avx2(dst: &mut [u8], src: &[u8], coeff: u8) {
    use std::arch::x86_64::*;
    let mut t_low = [0u8; 16];
    let mut t_high = [0u8; 16];
    for i in 0..16 {
        t_low[i] = GF256.mul[coeff as usize][i];
        t_high[i] = GF256.mul[coeff as usize][i << 4];
    }
    let low_v128 = _mm_loadu_si128(t_low.as_ptr() as *const __m128i);
    let high_v128 = _mm_loadu_si128(t_high.as_ptr() as *const __m128i);
    let low_table = _mm256_set_m128i(low_v128, low_v128);
    let high_table = _mm256_set_m128i(high_v128, high_v128);
    let mask_low = _mm256_set1_epi8(0x0F);

    let len = dst.len().min(src.len());
    let mut i = 0usize;
    // 2x unrolled dual-port pipeline: processes 64 bytes per cycle saturating ports 1 & 5
    while i + 64 <= len {
        let s_ptr0 = src.as_ptr().add(i) as *const __m256i;
        let s_ptr1 = src.as_ptr().add(i + 32) as *const __m256i;
        let d_ptr0 = dst.as_mut_ptr().add(i) as *mut __m256i;
        let d_ptr1 = dst.as_mut_ptr().add(i + 32) as *mut __m256i;

        let s0 = _mm256_loadu_si256(s_ptr0);
        let s1 = _mm256_loadu_si256(s_ptr1);

        let s_low0 = _mm256_and_si256(s0, mask_low);
        let s_low1 = _mm256_and_si256(s1, mask_low);

        let s_high0 = _mm256_and_si256(_mm256_srli_epi16(s0, 4), mask_low);
        let s_high1 = _mm256_and_si256(_mm256_srli_epi16(s1, 4), mask_low);

        let p_low0 = _mm256_shuffle_epi8(low_table, s_low0);
        let p_low1 = _mm256_shuffle_epi8(low_table, s_low1);

        let p_high0 = _mm256_shuffle_epi8(high_table, s_high0);
        let p_high1 = _mm256_shuffle_epi8(high_table, s_high1);

        let prod0 = _mm256_xor_si256(p_low0, p_high0);
        let prod1 = _mm256_xor_si256(p_low1, p_high1);

        let d0 = _mm256_loadu_si256(d_ptr0);
        let d1 = _mm256_loadu_si256(d_ptr1);

        _mm256_storeu_si256(d_ptr0, _mm256_xor_si256(d0, prod0));
        _mm256_storeu_si256(d_ptr1, _mm256_xor_si256(d1, prod1));

        i += 64;
    }

    while i + 32 <= len {
        let s_ptr = src.as_ptr().add(i) as *const __m256i;
        let d_ptr = dst.as_mut_ptr().add(i) as *mut __m256i;

        let s = _mm256_loadu_si256(s_ptr);
        let s_low = _mm256_and_si256(s, mask_low);
        let s_high = _mm256_and_si256(_mm256_srli_epi16(s, 4), mask_low);

        let p_low = _mm256_shuffle_epi8(low_table, s_low);
        let p_high = _mm256_shuffle_epi8(high_table, s_high);
        let prod = _mm256_xor_si256(p_low, p_high);

        let d = _mm256_loadu_si256(d_ptr);
        let res = _mm256_xor_si256(d, prod);
        _mm256_storeu_si256(d_ptr, res);

        i += 32;
    }

    let lut = &GF256.mul[coeff as usize];
    while i < len {
        dst[i] ^= lut[src[i] as usize];
        i += 1;
    }
}

#[inline]
fn gf_mul_add_slice(dst: &mut [u8], src: &[u8], coeff: u8) {
    if coeff == 0 {
        return;
    }
    if coeff == 1 {
        let mut d_chunks = dst.chunks_exact_mut(32);
        let mut s_chunks = src.chunks_exact(32);
        for (dc, sc) in (&mut d_chunks).zip(&mut s_chunks) {
            for j in 0..32 {
                dc[j] ^= sc[j];
            }
        }
        for (d, &s) in d_chunks.into_remainder().iter_mut().zip(s_chunks.remainder()) {
            *d ^= s;
        }
        return;
    }

    #[cfg(target_arch = "x86_64")]
    {
        if is_x86_feature_detected!("avx2") {
            unsafe {
                gf_mul_add_slice_avx2(dst, src, coeff);
            }
            return;
        }
    }

    let lut = &GF256.mul[coeff as usize];
    let mut d_chunks = dst.chunks_exact_mut(32);
    let mut s_chunks = src.chunks_exact(32);
    for (dc, sc) in (&mut d_chunks).zip(&mut s_chunks) {
        for j in 0..32 {
            dc[j] ^= lut[sc[j] as usize];
        }
    }
    for (d, &s) in d_chunks.into_remainder().iter_mut().zip(s_chunks.remainder()) {
        *d ^= lut[s as usize];
    }
}

struct RecoveryStripeTask {
    stripe: usize,
    row_start: usize,
    row_end: usize,
}

fn build_recovery_record(
    protected_payload: &[u8],
    redundancy: RecoveryRedundancy,
    workers: usize,
    cancelled: &AtomicBool,
) -> io::Result<Vec<u8>> {
    let pct = redundancy.percentage();
    if pct == 0 || protected_payload.is_empty() {
        return Ok(Vec::new());
    }
    let shard_size = RECOVERY_SHARD_SIZE;
    let k_total = (protected_payload.len() + shard_size - 1) / shard_size;
    let num_stripes = (k_total + MAX_STRIPE_DATA_SHARDS - 1) / MAX_STRIPE_DATA_SHARDS;
    let max_k_in_stripe = (k_total + num_stripes - 1) / num_stripes;
    let m_per_stripe = ((max_k_in_stripe * pct + 99) / 100).max(1).min(MAX_STRIPE_PARITY_SHARDS);
    let m_total = num_stripes * m_per_stripe;

    let active_workers = workers.max(1);

    // 1. Parallel contention-free data shard hashing
    let mut data_hashes = vec![[0u8; 32]; k_total];
    let hash_workers = active_workers.min(k_total.max(1));
    let hash_chunk_size = (k_total + hash_workers - 1) / hash_workers;
    thread::scope(|s| {
        for (chunk_idx, slice) in data_hashes.chunks_mut(hash_chunk_size).enumerate() {
            let start_g = chunk_idx * hash_chunk_size;
            s.spawn(move || {
                let mut padded = vec![0u8; shard_size];
                for (offset, item) in slice.iter_mut().enumerate() {
                    if cancelled.load(Ordering::Relaxed) {
                        return;
                    }
                    let g = start_g + offset;
                    let start = g * shard_size;
                    let end = (start + shard_size).min(protected_payload.len());
                    let sl = &protected_payload[start..end];
                    let src_ref = if sl.len() == shard_size {
                        sl
                    } else {
                        padded[..sl.len()].copy_from_slice(sl);
                        padded[sl.len()..].fill(0);
                        &padded[..]
                    };
                    *item = blake3_hash(src_ref);
                }
            });
        }
    });

    if cancelled.load(Ordering::Relaxed) {
        return Err(io::Error::new(io::ErrorKind::Interrupted, "Operation cancelled by user"));
    }

    // 2. Multi-core task partitioning: dynamically chunk parity rows across cores
    // when num_stripes < active_workers so that small/medium archives utilize all CPU cores.
    let threads_per_stripe = ((active_workers + num_stripes - 1) / num_stripes).max(1);
    let rows_per_task = ((m_per_stripe + threads_per_stripe - 1) / threads_per_stripe).max(1);

    let mut tasks = Vec::new();
    for stripe in 0..num_stripes {
        let mut r = 0usize;
        while r < m_per_stripe {
            let r_end = (r + rows_per_task).min(m_per_stripe);
            tasks.push(RecoveryStripeTask {
                stripe,
                row_start: r,
                row_end: r_end,
            });
            r = r_end;
        }
    }

    let parity_workers = active_workers.min(tasks.len().max(1));
    let task_idx_atomic = AtomicUsize::new(0);
    let results_collector = Arc::new(Mutex::new(Vec::with_capacity(tasks.len())));

    thread::scope(|s| {
        for _ in 0..parity_workers {
            let results_ref = Arc::clone(&results_collector);
            let t_idx_ref = &task_idx_atomic;
            let tasks_ref = &tasks;
            s.spawn(move || {
                let mut padded = vec![0u8; shard_size];
                loop {
                    if cancelled.load(Ordering::Relaxed) {
                        break;
                    }
                    let idx = t_idx_ref.fetch_add(1, Ordering::Relaxed);
                    if idx >= tasks_ref.len() {
                        break;
                    }
                    let task = &tasks_ref[idx];
                    let row_count = task.row_end - task.row_start;
                    let mut local_parities = vec![vec![0u8; shard_size]; row_count];

                    let mut g = task.stripe;
                    while g < k_total {
                        if cancelled.load(Ordering::Relaxed) {
                            return;
                        }
                        let start = g * shard_size;
                        let end = (start + shard_size).min(protected_payload.len());
                        let sl = &protected_payload[start..end];
                        let src_ref = if sl.len() == shard_size {
                            sl
                        } else {
                            padded[..sl.len()].copy_from_slice(sl);
                            padded[sl.len()..].fill(0);
                            &padded[..]
                        };
                        let local_col = g / num_stripes;
                        for (r_idx, row) in (task.row_start..task.row_end).enumerate() {
                            let coeff = cauchy_coeff(row, local_col);
                            gf_mul_add_slice(&mut local_parities[r_idx], src_ref, coeff);
                        }
                        g += num_stripes;
                    }

                    results_ref.lock().unwrap_or_else(|e| e.into_inner()).push((
                        task.stripe,
                        task.row_start,
                        local_parities,
                    ));
                }
            });
        }
    });

    if cancelled.load(Ordering::Relaxed) {
        return Err(io::Error::new(io::ErrorKind::Interrupted, "Operation cancelled by user"));
    }

    let mut parity_shards = vec![vec![0u8; shard_size]; m_total];
    let collected_results = Arc::try_unwrap(results_collector)
        .map(|m| m.into_inner().unwrap_or_else(|p| p.into_inner()))
        .unwrap_or_else(|arc| arc.lock().unwrap_or_else(|p| p.into_inner()).clone());

    for (stripe, row_start, rows) in collected_results {
        for (r_idx, shard) in rows.into_iter().enumerate() {
            let global_idx = stripe * m_per_stripe + row_start + r_idx;
            parity_shards[global_idx] = shard;
        }
    }

    // 3. Parallel parity shard hashing
    let mut parity_hashes = vec![[0u8; 32]; m_total];
    let p_hash_workers = active_workers.min(m_total.max(1));
    let p_chunk_size = (m_total + p_hash_workers - 1) / p_hash_workers;
    let parity_shards_ref = &parity_shards;

    thread::scope(|s| {
        for (chunk_idx, slice) in parity_hashes.chunks_mut(p_chunk_size).enumerate() {
            let start_p = chunk_idx * p_chunk_size;
            s.spawn(move || {
                for (offset, item) in slice.iter_mut().enumerate() {
                    let p = start_p + offset;
                    *item = blake3_hash(&parity_shards_ref[p]);
                }
            });
        }
    });

    let mut body = Vec::with_capacity((k_total + m_total) * 32 + m_total * shard_size);
    for h in &data_hashes {
        body.extend_from_slice(h);
    }
    for h in &parity_hashes {
        body.extend_from_slice(h);
    }
    for p in &parity_shards {
        body.extend_from_slice(p);
    }
    let body_hash = blake3_hash(&body);
    let mut out = Vec::with_capacity(64 + body.len() + 16);
    out.extend_from_slice(RECOVERY_MAGIC);
    out.extend_from_slice(&(protected_payload.len() as u64).to_le_bytes());
    out.extend_from_slice(&(shard_size as u32).to_le_bytes());
    out.extend_from_slice(&(num_stripes as u32).to_le_bytes());
    out.extend_from_slice(&(k_total as u32).to_le_bytes());
    out.extend_from_slice(&(m_per_stripe as u32).to_le_bytes());
    out.extend_from_slice(&body_hash);
    out.extend_from_slice(&body);
    let total_rec_len = (out.len() + 16) as u64;
    out.extend_from_slice(&total_rec_len.to_le_bytes());
    out.extend_from_slice(RECOVERY_MAGIC);
    Ok(out)
}

// Strict validation of recovery header and trailer to prevent false positives
fn locate_recovery_record_start(work_bytes: &[u8]) -> io::Result<usize> {
    if work_bytes.len() >= 80 && &work_bytes[work_bytes.len() - 8..] == RECOVERY_MAGIC {
        let total_len = parse_u64_le(work_bytes, work_bytes.len() - 16)? as usize;
        if let Some(start) = work_bytes.len().checked_sub(total_len) {
            if work_bytes.get(start..start + 8) == Some(RECOVERY_MAGIC) {
                return Ok(start);
            }
        }
    }
    let scan_floor = work_bytes.len().saturating_sub(64 * 1024 * 1024);
    let tail_slice = &work_bytes[scan_floor..];
    tail_slice
        .windows(8)
        .rposition(|w| w == RECOVERY_MAGIC)
        .and_then(|rel_pos| {
            let pos = scan_floor + rel_pos;
            if pos >= 8 {
                if let Ok(total_len) = parse_u64_le(work_bytes, pos - 8) {
                    if let Some(start) = (pos + 8).checked_sub(total_len as usize) {
                        if work_bytes.get(start..start + 8) == Some(RECOVERY_MAGIC) {
                            return Some(start);
                        }
                    }
                }
            }
            if pos + 64 <= work_bytes.len() && &work_bytes[pos..pos + 8] == RECOVERY_MAGIC {
                let shard_sz = parse_u32_le(work_bytes, pos + 16).unwrap_or(0);
                let stripes = parse_u32_le(work_bytes, pos + 20).unwrap_or(0);
                if shard_sz > 0 && stripes > 0 {
                    return Some(pos);
                }
            }
            None
        })
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "No OXIDREC2 recovery record found"))
}

fn repair_archive_buffer(archive_bytes: &mut Vec<u8>) -> io::Result<(usize, usize)> {
    let mut sfx_prefix = Vec::new();
    let mut sfx_suffix = Vec::new();
    let mut work_bytes = archive_bytes.clone();
    if work_bytes.len() >= 48 && &work_bytes[work_bytes.len() - 8..] == SFX_TRAILER_MAGIC {
        let start = parse_u64_le(&work_bytes, work_bytes.len() - 24)? as usize;
        let end = parse_u64_le(&work_bytes, work_bytes.len() - 16)? as usize;
        if start >= 1024
            && end > start
            && end - start >= 64
            && end <= work_bytes.len() - 24
        {
            sfx_prefix = work_bytes[..start].to_vec();
            // Exclude old 24-byte trailer so trailer is never duplicated on reconstruction
            sfx_suffix = work_bytes[end..work_bytes.len().saturating_sub(24)].to_vec();
            work_bytes = work_bytes[start..end].to_vec();
        }
    }
    let rec_start = locate_recovery_record_start(&work_bytes)?;
    let rec = &work_bytes[rec_start..];
    if rec.len() < 64 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Truncated recovery header"));
    }
    let protected_len = parse_u64_le(rec, 8)? as usize;
    let shard_size = parse_u32_le(rec, 16)? as usize;
    let num_stripes = parse_u32_le(rec, 20)? as usize;
    let k_total = parse_u32_le(rec, 24)? as usize;
    let m_per_stripe = parse_u32_le(rec, 28)? as usize;
    if shard_size == 0
        || num_stripes == 0
        || k_total == 0
        || m_per_stripe == 0
        || protected_len == 0
        || protected_len > k_total.saturating_mul(shard_size)
    {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Corrupt recovery record geometry"));
    }
    let m_total = num_stripes.saturating_mul(m_per_stripe);
    let total_shards = k_total.saturating_add(m_total);
    let hash_bytes = total_shards.saturating_mul(32);
    let parity_offset = 64usize.saturating_add(hash_bytes);
    if rec.len() < parity_offset.saturating_add(m_total.saturating_mul(shard_size)) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Parity payload truncated"));
    }
    let mut expected_data_hashes = Vec::with_capacity(k_total);
    for g in 0..k_total {
        let mut h = [0u8; 32];
        h.copy_from_slice(&rec[64 + g * 32..64 + (g + 1) * 32]);
        expected_data_hashes.push(h);
    }
    let mut expected_parity_hashes = Vec::with_capacity(m_total);
    for p in 0..m_total {
        let mut h = [0u8; 32];
        let base = 64 + (k_total + p) * 32;
        h.copy_from_slice(&rec[base..base + 32]);
        expected_parity_hashes.push(h);
    }
    let mut parity_shards = Vec::with_capacity(m_total);
    let mut parity_valid = Vec::with_capacity(m_total);
    for p in 0..m_total {
        let off = parity_offset + p * shard_size;
        let slice = &rec[off..off + shard_size];
        parity_valid.push(blake3_hash(slice) == expected_parity_hashes[p]);
        parity_shards.push(slice.to_vec());
    }
    let rec_tail = rec.to_vec();
    let mut data_shards = vec![vec![0u8; shard_size]; k_total];
    let mut data_valid = vec![false; k_total];
    for g in 0..k_total {
        let start = g * shard_size;
        if start < rec_start {
            let end = (start + shard_size).min(rec_start).min(protected_len);
            let avail = end.saturating_sub(start);
            data_shards[g][..avail].copy_from_slice(&work_bytes[start..start + avail]);
        }
        data_valid[g] = blake3_hash(&data_shards[g]) == expected_data_hashes[g];
    }
    let mut total_repaired = 0usize;
    for stripe in 0..num_stripes {
        let mut damaged = Vec::new();
        let mut healthy = Vec::new();
        let mut g = stripe;
        while g < k_total {
            let local_col = g / num_stripes;
            if data_valid[g] { healthy.push((local_col, g)); } else { damaged.push((local_col, g)); }
            g += num_stripes;
        }
        if damaged.is_empty() { continue; }
        let mut intact_parity = Vec::new();
        for row in 0..m_per_stripe {
            let p_idx = stripe * m_per_stripe + row;
            if parity_valid[p_idx] { intact_parity.push((row, p_idx)); }
        }
        if damaged.len() > intact_parity.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Corrupted shards exceed intact parity shards"));
        }
        let e_count = damaged.len();
        let mut rhs_shards = Vec::with_capacity(e_count);
        let mut chosen_rows = Vec::with_capacity(e_count);
        for &(row, p_idx) in intact_parity.iter().take(e_count) {
            let mut rhs = parity_shards[p_idx].clone();
            for &(h_col, h_global) in &healthy {
                let coeff = cauchy_coeff(row, h_col);
                gf_mul_add_slice(&mut rhs, &data_shards[h_global], coeff);
            }
            rhs_shards.push(rhs);
            chosen_rows.push(row);
        }
        let mut mat = vec![vec![0u8; e_count]; e_count];
        for r in 0..e_count {
            for c in 0..e_count {
                mat[r][c] = cauchy_coeff(chosen_rows[r], damaged[c].0);
            }
        }
        for pivot in 0..e_count {
            let mut sel = pivot;
            while sel < e_count && mat[sel][pivot] == 0 { sel += 1; }
            if sel == e_count {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "Singular Cauchy matrix"));
            }
            mat.swap(pivot, sel);
            rhs_shards.swap(pivot, sel);
            let inv = gf_inv(mat[pivot][pivot]);
            for c in pivot..e_count { mat[pivot][c] = gf_mul(mat[pivot][c], inv); }
            let mut scaled = vec![0u8; shard_size];
            gf_mul_add_slice(&mut scaled, &rhs_shards[pivot], inv);
            rhs_shards[pivot] = scaled;
            for r in 0..e_count {
                if r != pivot && mat[r][pivot] != 0 {
                    let factor = mat[r][pivot];
                    for c in pivot..e_count {
                        let sub = gf_mul(factor, mat[pivot][c]);
                        mat[r][c] ^= sub;
                    }
                    if r < pivot {
                        let (top, bot) = rhs_shards.split_at_mut(pivot);
                        gf_mul_add_slice(&mut top[r], &bot[0], factor);
                    } else {
                        let (top, bot) = rhs_shards.split_at_mut(r);
                        gf_mul_add_slice(&mut bot[0], &top[pivot], factor);
                    }
                }
            }
        }
        for (idx, &(_, global_col)) in damaged.iter().enumerate() {
            if blake3_hash(&rhs_shards[idx]) != expected_data_hashes[global_col] {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "Post-repair BLAKE3 failure"));
            }
            data_shards[global_col] = std::mem::take(&mut rhs_shards[idx]);
            total_repaired += 1;
        }
    }
    let mut reconstructed = Vec::with_capacity(sfx_prefix.len() + protected_len + rec_tail.len() + sfx_suffix.len());
    reconstructed.extend_from_slice(&sfx_prefix);
    let mut written = 0usize;
    for shard in &data_shards {
        let take = (protected_len - written).min(shard_size);
        reconstructed.extend_from_slice(&shard[..take]);
        written += take;
    }
    reconstructed.extend_from_slice(&rec_tail);
    if !sfx_suffix.is_empty() {
        let new_start = sfx_prefix.len() as u64;
        let new_end = (sfx_prefix.len() + protected_len + rec_tail.len()) as u64;
        reconstructed.extend_from_slice(&new_start.to_le_bytes());
        reconstructed.extend_from_slice(&new_end.to_le_bytes());
        reconstructed.extend_from_slice(SFX_TRAILER_MAGIC);
    }
    *archive_bytes = reconstructed;
    Ok((total_repaired, k_total))
}

// ============================================================================
// 5. ZSTD + LZMA2 + BCJ/DELTA PRE-FILTERS & DICTIONARY CARRY ENGINE
// ============================================================================

struct BlockProfile {
    incompressible: bool,
    has_x86_calls: bool,
    delta_favored: bool,
}

fn profile_block_entropy(src: &[u8]) -> BlockProfile {
    // Fast path: immediate executable header detection
    let is_exec = src.starts_with(b"MZ")
        || src.starts_with(b"\x7FELF")
        || src.starts_with(b"\xFE\xED\xFA\xCE")
        || src.starts_with(b"\xCE\xFA\xED\xFE")
        || src.starts_with(b"\xFE\xED\xFA\xCF")
        || src.starts_with(b"\xCF\xFA\xED\xFE");

    if src.len() < 4096 {
        return BlockProfile {
            incompressible: false,
            has_x86_calls: is_exec || src.len() >= 5,
            delta_favored: !is_exec,
        };
    }
    let mut freq = [0u32; 256];
    let mut x86_hits = 0u32;
    let mut raw_run_matches = 0u32;
    let mut delta_run_matches = 0u32;
    let mut sampled = 0u32;
    let windows = 64usize;
    let step = (src.len() - 256) / windows;
    for w in 0..windows {
        let base = w * step;
        let win = &src[base..base + 256];
        for i in 0..256 {
            let b = win[i];
            freq[b as usize] += 1;
            sampled += 1;
            if i >= 2 {
                if win[i] == win[i - 1] {
                    raw_run_matches += 1;
                }
                let d1 = win[i].wrapping_sub(win[i - 1]);
                let d0 = win[i - 1].wrapping_sub(win[i - 2]);
                if d1 == d0 {
                    delta_run_matches += 1;
                }
            }
            if i + 4 < 256 && (b == 0xE8 || b == 0xE9) && (win[i + 4] == 0x00 || win[i + 4] == 0xFF) {
                x86_hits += 1;
            }
        }
    }
    let inv_n = 1.0_f64 / (sampled as f64);
    let mut entropy = 0.0_f64;
    for &c in &freq {
        if c > 0 {
            let p = (c as f64) * inv_n;
            entropy -= p * p.log2();
        }
    }
    BlockProfile {
        incompressible: entropy > 7.985 && raw_run_matches < 6 && delta_run_matches < 6,
        has_x86_calls: is_exec || x86_hits >= 4,
        delta_favored: !is_exec && (delta_run_matches > raw_run_matches + 12),
    }
}

// Advance by 5 bytes upon instruction match so transformed immediate addresses are not re-interpreted as nested opcodes
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn bcj_x86_encode_avx2(buf: &mut [u8]) {
    use std::arch::x86_64::*;
    if buf.len() < 5 { return; }
    let limit = buf.len() - 5;
    let v_e8 = _mm256_set1_epi8(0xE8u8 as i8);
    let v_e9 = _mm256_set1_epi8(0xE9u8 as i8);
    let mut i = 0usize;
    while i <= limit {
        if i + 32 <= limit {
            let chunk = _mm256_loadu_si256(buf.as_ptr().add(i) as *const __m256i);
            let m_e8 = _mm256_cmpeq_epi8(chunk, v_e8);
            let m_e9 = _mm256_cmpeq_epi8(chunk, v_e9);
            let matches = _mm256_or_si256(m_e8, m_e9);
            let mask = _mm256_movemask_epi8(matches) as u32;
            if mask == 0 {
                i += 32;
                continue;
            }
            let tz = mask.trailing_zeros() as usize;
            i += tz;
        }
        let op = buf[i];
        if (op == 0xE8 || op == 0xE9) && (buf[i + 4] == 0x00 || buf[i + 4] == 0xFF) {
            let rel24 = (buf[i + 1] as u32) | ((buf[i + 2] as u32) << 8) | ((buf[i + 3] as u32) << 16);
            let abs24 = rel24.wrapping_add((i + 5) as u32) & 0x00FF_FFFF;
            buf[i + 1] = abs24 as u8;
            buf[i + 2] = (abs24 >> 8) as u8;
            buf[i + 3] = (abs24 >> 16) as u8;
            i += 5;
        } else {
            i += 1;
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn bcj_x86_decode_avx2(buf: &mut [u8]) {
    use std::arch::x86_64::*;
    if buf.len() < 5 { return; }
    let limit = buf.len() - 5;
    let v_e8 = _mm256_set1_epi8(0xE8u8 as i8);
    let v_e9 = _mm256_set1_epi8(0xE9u8 as i8);
    let mut i = 0usize;
    while i <= limit {
        if i + 32 <= limit {
            let chunk = _mm256_loadu_si256(buf.as_ptr().add(i) as *const __m256i);
            let m_e8 = _mm256_cmpeq_epi8(chunk, v_e8);
            let m_e9 = _mm256_cmpeq_epi8(chunk, v_e9);
            let matches = _mm256_or_si256(m_e8, m_e9);
            let mask = _mm256_movemask_epi8(matches) as u32;
            if mask == 0 {
                i += 32;
                continue;
            }
            let tz = mask.trailing_zeros() as usize;
            i += tz;
        }
        let op = buf[i];
        if (op == 0xE8 || op == 0xE9) && (buf[i + 4] == 0x00 || buf[i + 4] == 0xFF) {
            let abs24 = (buf[i + 1] as u32) | ((buf[i + 2] as u32) << 8) | ((buf[i + 3] as u32) << 16);
            let rel24 = abs24.wrapping_sub((i + 5) as u32) & 0x00FF_FFFF;
            buf[i + 1] = rel24 as u8;
            buf[i + 2] = (rel24 >> 8) as u8;
            buf[i + 3] = (rel24 >> 16) as u8;
            i += 5;
        } else {
            i += 1;
        }
    }
}

// Vectorized BCJ filter: AVX2 32-byte pre-scanning with scalar fallback
fn bcj_x86_encode(src: &[u8], dst: &mut [u8]) {
    dst.copy_from_slice(src);
    if dst.len() < 5 { return; }
    #[cfg(target_arch = "x86_64")]
    {
        if is_x86_feature_detected!("avx2") {
            unsafe { bcj_x86_encode_avx2(dst); }
            return;
        }
    }
    let limit = dst.len() - 5;
    let mut i = 0usize;
    while i <= limit {
        let op = dst[i];
        if (op == 0xE8 || op == 0xE9) && (dst[i + 4] == 0x00 || dst[i + 4] == 0xFF) {
            let rel24 = (dst[i + 1] as u32) | ((dst[i + 2] as u32) << 8) | ((dst[i + 3] as u32) << 16);
            let abs24 = rel24.wrapping_add((i + 5) as u32) & 0x00FF_FFFF;
            dst[i + 1] = abs24 as u8;
            dst[i + 2] = (abs24 >> 8) as u8;
            dst[i + 3] = (abs24 >> 16) as u8;
            i += 5;
        } else {
            i += 1;
        }
    }
}

fn bcj_x86_decode(buf: &mut [u8]) {
    if buf.len() < 5 { return; }
    #[cfg(target_arch = "x86_64")]
    {
        if is_x86_feature_detected!("avx2") {
            unsafe { bcj_x86_decode_avx2(buf); }
            return;
        }
    }
    let limit = buf.len() - 5;
    let mut i = 0usize;
    while i <= limit {
        let op = buf[i];
        if (op == 0xE8 || op == 0xE9) && (buf[i + 4] == 0x00 || buf[i + 4] == 0xFF) {
            let abs24 = (buf[i + 1] as u32) | ((buf[i + 2] as u32) << 8) | ((buf[i + 3] as u32) << 16);
            let rel24 = abs24.wrapping_sub((i + 5) as u32) & 0x00FF_FFFF;
            buf[i + 1] = rel24 as u8;
            buf[i + 2] = (rel24 >> 8) as u8;
            buf[i + 3] = (rel24 >> 16) as u8;
            i += 5;
        } else {
            i += 1;
        }
    }
}

fn delta8_encode(src: &[u8], dst: &mut [u8]) {
    if src.is_empty() { return; }
    dst[0] = src[0];
    for i in 1..src.len() { dst[i] = src[i].wrapping_sub(src[i - 1]); }
}

fn delta8_decode(buf: &mut [u8]) {
    for i in 1..buf.len() { buf[i] = buf[i].wrapping_add(buf[i - 1]); }
}

#[repr(align(64))]
struct WorkerArena {
    transformed_buf: Vec<u8>,
    verify_buf: Vec<u8>,
    comp_scratch: Vec<u8>,
}

impl WorkerArena {
    fn new(block_size: usize) -> io::Result<Self> {
        let bound = zstd::zstd_safe::compress_bound(block_size);
        Ok(Self {
            transformed_buf: vec![0u8; block_size],
            verify_buf: vec![0u8; block_size],
            comp_scratch: Vec::with_capacity(bound),
        })
    }
}

fn zstd_compress_with_dict_into(
    src: &[u8],
    dict: &[u8],
    level: i32,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    out.clear();
    let mut encoder = zstd::stream::Encoder::with_dictionary(out, level, dict)?;
    encoder.write_all(src)?;
    encoder.finish()?;
    Ok(())
}

fn zstd_decompress_with_dict(comp: &[u8], dict: &[u8], dst: &mut [u8]) -> io::Result<()> {
    let mut decoder = zstd::stream::Decoder::with_dictionary(Cursor::new(comp), dict)?;
    decoder.read_exact(dst)?;
    let mut extra = [0u8; 1];
    if decoder.read(&mut extra)? != 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Trailing bytes in Zstd block"));
    }
    Ok(())
}

fn lzma2_compress_block_into(src: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
    out.clear();
    let mut reader = Cursor::new(src);
    lzma_rs::lzma2_compress(&mut reader, out)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("LZMA2 encode error: {}", e)))?;
    Ok(())
}

fn lzma2_decompress_block(comp: &[u8], dst: &mut [u8]) -> io::Result<()> {
    let expected_len = dst.len();
    let mut reader = Cursor::new(comp);
    let mut writer = Cursor::new(dst);
    lzma_rs::lzma2_decompress(&mut reader, &mut writer)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("LZMA2 decode error: {}", e)))?;
    if (writer.position() as usize) != expected_len {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "LZMA2 decompressed length mismatch"));
    }
    Ok(())
}

// ============================================================================
// 6. UNIFIED MULTI-FORMAT MANIFEST (.OXZ / .ZIP / .7Z)
// ============================================================================

#[derive(Clone, Debug)]
pub struct FileEntry {
    pub rel_path: String,
    pub uncompressed_size: u64,
    pub solid_offset: u64,
    pub blake3_hash: [u8; 32],
    pub legacy_crc32: u32,
    pub mtime_secs: u64,
    pub mode_or_attrs: u32,
}

#[derive(Clone, Debug)]
pub struct BlockDescriptor {
    pub filter: TransformFilter,
    pub has_dict_carry: bool,
    pub codec: CodecId,
    pub uncompressed_size: u32,
    pub compressed_size: u32,
    pub solid_stream_offset: u64,
    pub blake3_hash: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct ArchiveManifest {
    pub format: ArchiveFormat,
    pub base_archive_path: PathBuf,
    pub volume_paths: Vec<PathBuf>,
    pub total_archive_bytes: u64,
    pub recovery_bytes: u64,
    pub block_size: usize,
    pub is_sfx: bool,
    pub is_encrypted: bool,
    pub files: Vec<FileEntry>,
    pub blocks: Vec<BlockDescriptor>,
}

pub struct CompressedBlockPayload {
    pub filter: TransformFilter,
    pub has_dict_carry: bool,
    pub codec: CodecId,
    pub uncompressed_size: u32,
    pub blake3_hash: [u8; 32],
    pub data: Vec<u8>,
}

// Heuristic-guided compression and dictionary decoupling
fn compress_block_race(
    raw_block: &[u8],
    prev_tail_dict: Option<&[u8]>,
    preset: CompressionPreset,
    arena: &mut WorkerArena,
    cancelled: &AtomicBool,
) -> CompressedBlockPayload {
    let orig_len = raw_block.len();
    if cancelled.load(Ordering::Relaxed) || preset == CompressionPreset::Store || orig_len == 0 {
        return CompressedBlockPayload {
            filter: TransformFilter::Raw,
            has_dict_carry: false,
            codec: CodecId::Store,
            uncompressed_size: orig_len as u32,
            blake3_hash: if cancelled.load(Ordering::Relaxed) { [0u8; 32] } else { blake3_hash(raw_block) },
            data: if cancelled.load(Ordering::Relaxed) { Vec::new() } else { raw_block.to_vec() },
        };
    }
    let hash = blake3_hash(raw_block);
    let prof = profile_block_entropy(raw_block);
    if prof.incompressible {
        return CompressedBlockPayload {
            filter: TransformFilter::Raw,
            has_dict_carry: false,
            codec: CodecId::Store,
            uncompressed_size: orig_len as u32,
            blake3_hash: hash,
            data: raw_block.to_vec(),
        };
    }
    let mut best_filter = TransformFilter::Raw;
    let mut best_has_dict = false;
    let mut best_codec = CodecId::Store;
    let mut best_data: Option<Vec<u8>> = None;
    let mut best_len = orig_len;
    let zstd_level = match preset {
        CompressionPreset::FastZstd => 3,
        CompressionPreset::BalancedZstd => 9,
        CompressionPreset::UltraHybridRace => 15,
        CompressionPreset::Store => 0,
    };

    // Heuristically construct candidate filters without redundant evaluations:
    // - FastZstd: single-candidate fast path (zero racing)
    // - BalancedZstd: at most 2 candidates (Raw + BCJ/Delta if profile indicates)
    // - UltraHybridRace: up to 3 candidates evaluated with Zstd first
    let mut candidate_filters = [TransformFilter::Raw; 3];
    let mut filter_count = 0usize;

    match preset {
        CompressionPreset::Store => {}
        CompressionPreset::FastZstd => {
            let filter = if prof.has_x86_calls {
                TransformFilter::BcjX86
            } else if prof.delta_favored {
                TransformFilter::Delta8
            } else {
                TransformFilter::Raw
            };
            candidate_filters[0] = filter;
            filter_count = 1;
        }
        CompressionPreset::BalancedZstd => {
            candidate_filters[0] = TransformFilter::Raw;
            filter_count = 1;
            if prof.has_x86_calls {
                candidate_filters[1] = TransformFilter::BcjX86;
                filter_count = 2;
            } else if prof.delta_favored {
                candidate_filters[1] = TransformFilter::Delta8;
                filter_count = 2;
            }
        }
        CompressionPreset::UltraHybridRace => {
            candidate_filters[0] = TransformFilter::Raw;
            filter_count = 1;
            if prof.has_x86_calls {
                candidate_filters[filter_count] = TransformFilter::BcjX86;
                filter_count += 1;
            }
            if prof.delta_favored {
                candidate_filters[filter_count] = TransformFilter::Delta8;
                filter_count += 1;
            }
        }
    }

    // Step 1: Run Zstd on candidate filters into reusable arena.comp_scratch
    for &flt in &candidate_filters[..filter_count] {
        if cancelled.load(Ordering::Relaxed) {
            break;
        }
        let candidate: &[u8] = match flt {
            TransformFilter::Raw => raw_block,
            TransformFilter::BcjX86 => {
                bcj_x86_encode(raw_block, &mut arena.transformed_buf[..orig_len]);
                &arena.transformed_buf[..orig_len]
            }
            TransformFilter::Delta8 => {
                delta8_encode(raw_block, &mut arena.transformed_buf[..orig_len]);
                &arena.transformed_buf[..orig_len]
            }
        };
        let dict_slice: &[u8] = if flt == TransformFilter::Raw
            && matches!(preset, CompressionPreset::BalancedZstd | CompressionPreset::UltraHybridRace)
        {
            prev_tail_dict.unwrap_or(&[])
        } else {
            &[]
        };
        let use_dict = !dict_slice.is_empty();
        if zstd_compress_with_dict_into(candidate, dict_slice, zstd_level, &mut arena.comp_scratch).is_ok() {
            let c_len = arena.comp_scratch.len();
            if c_len < best_len {
                best_filter = flt;
                best_has_dict = use_dict;
                best_codec = CodecId::Zstd;
                best_len = c_len;
                best_data = Some(arena.comp_scratch.clone());
            }
        }

        // Check if Raw filter without dictionary achieves a near-identical ratio.
        // If dictionary carry provides < 1.5% improvement, decoupling this block creates an
        // independent anchor block that enables parallel extraction across CPU cores!
        if use_dict && flt == TransformFilter::Raw && best_codec == CodecId::Zstd {
            if zstd_compress_with_dict_into(candidate, &[], zstd_level, &mut arena.comp_scratch).is_ok() {
                let nodict_len = arena.comp_scratch.len();
                let threshold = best_len + (best_len / 64).max(512); // Within ~1.5%
                if nodict_len <= threshold {
                    best_has_dict = false;
                    best_len = nodict_len;
                    best_data = Some(arena.comp_scratch.clone());
                }
            }
        }
    }

    // Step 2: In UltraHybridRace, test LZMA2 on the winning filter candidate with smart gating.
    // Skip LZMA2 if:
    // 1. Block failed to compress with Zstd (best_len >= orig_len)
    // 2. Zstd already achieved >= 4:1 compression ratio (best_len <= orig_len / 4), where
    //    LZMA2 takes high CPU time for negligible (<0.5%) gains.
    let lzma2_worthy = best_len < orig_len
        && (best_len > (orig_len / 4) || best_filter == TransformFilter::BcjX86 || prof.has_x86_calls);

    if !cancelled.load(Ordering::Relaxed)
        && preset == CompressionPreset::UltraHybridRace
        && lzma2_worthy
    {
        let candidate: &[u8] = match best_filter {
            TransformFilter::Raw => raw_block,
            TransformFilter::BcjX86 => {
                bcj_x86_encode(raw_block, &mut arena.transformed_buf[..orig_len]);
                &arena.transformed_buf[..orig_len]
            }
            TransformFilter::Delta8 => {
                delta8_encode(raw_block, &mut arena.transformed_buf[..orig_len]);
                &arena.transformed_buf[..orig_len]
            }
        };
        if lzma2_compress_block_into(candidate, &mut arena.comp_scratch).is_ok() {
            let lzma_len = arena.comp_scratch.len();
            if lzma_len < best_len {
                best_has_dict = false;
                best_codec = CodecId::Lzma2;
                let _ = best_len;
                best_data = Some(arena.comp_scratch.clone());
            }
        }
    }

    if cancelled.load(Ordering::Relaxed) {
        return CompressedBlockPayload {
            filter: TransformFilter::Raw,
            has_dict_carry: false,
            codec: CodecId::Store,
            uncompressed_size: orig_len as u32,
            blake3_hash: hash,
            data: Vec::new(),
        };
    }
    if let Some(comp_vec) = best_data {
        let verify_desc = BlockDescriptor {
            filter: best_filter,
            has_dict_carry: best_has_dict,
            codec: best_codec,
            uncompressed_size: orig_len as u32,
            compressed_size: comp_vec.len() as u32,
            solid_stream_offset: 0,
            blake3_hash: hash,
        };
        let dict_arg = if best_has_dict { prev_tail_dict } else { None };
        if decompress_block(&verify_desc, &comp_vec, dict_arg, &mut arena.verify_buf[..orig_len]).is_ok() {
            return CompressedBlockPayload {
                filter: best_filter,
                has_dict_carry: best_has_dict,
                codec: best_codec,
                uncompressed_size: orig_len as u32,
                blake3_hash: hash,
                data: comp_vec,
            };
        }
    }
    CompressedBlockPayload {
        filter: TransformFilter::Raw,
        has_dict_carry: false,
        codec: CodecId::Store,
        uncompressed_size: orig_len as u32,
        blake3_hash: hash,
        data: raw_block.to_vec(),
    }
}

fn decompress_block(
    desc: &BlockDescriptor,
    comp: &[u8],
    prev_tail_dict: Option<&[u8]>,
    dst: &mut [u8],
) -> io::Result<()> {
    let dict_slice: &[u8] = if desc.has_dict_carry {
        prev_tail_dict.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Block requires preceding 64 KiB dictionary carry-over",
            )
        })?
    } else {
        &[]
    };
    match desc.codec {
        CodecId::Store => {
            if comp.len() != dst.len() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "Store size mismatch"));
            }
            dst.copy_from_slice(comp);
        }
        CodecId::Zstd => {
            zstd_decompress_with_dict(comp, dict_slice, dst)?;
        }
        CodecId::Lzma2 => {
            lzma2_decompress_block(comp, dst)?;
        }
    }
    match desc.filter {
        TransformFilter::Raw => {}
        TransformFilter::BcjX86 => bcj_x86_decode(dst),
        TransformFilter::Delta8 => delta8_decode(dst),
    }
    if blake3_hash(dst) != desc.blake3_hash {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Decompressed block BLAKE3 verification failure"));
    }
    Ok(())
}


/// Restores filesystem timestamps and permissions/attributes across Windows and Unix platforms.
pub fn restore_file_metadata(path: &Path, mtime_secs: u64, mode_or_attrs: u32) {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        extern "system" {
            fn SetFileTime(
                hFile: isize,
                lpCreationTime: *const c_void,
                lpLastAccessTime: *const c_void,
                lpLastWriteTime: *const [u32; 2],
            ) -> i32;
            fn SetFileAttributesW(lpFileName: *const u16, dwFileAttributes: u32) -> i32;
        }
        if mtime_secs > 0 {
            if let Ok(handle) = WinHandle::new(unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    0x0100 | 0x0080, // FILE_WRITE_ATTRIBUTES | FILE_READ_ATTRIBUTES
                    0x01 | 0x02,      // FILE_SHARE_READ | FILE_SHARE_WRITE
                    null(),
                    3, // OPEN_EXISTING
                    0x0200_0000, // FILE_FLAG_BACKUP_SEMANTICS
                    0,
                )
            }) {
                let intervals = (mtime_secs as u64)
                    .saturating_mul(10_000_000)
                    .saturating_add(116_444_736_000_000_000);
                let ft = [intervals as u32, (intervals >> 32) as u32];
                unsafe {
                    SetFileTime(handle.0, null(), null(), &ft);
                }
            }
        }
        // Sanitize attributes: only apply if valid Windows attributes and not Unix permissions (0o170000)
        const SETTABLE_WIN_MASK: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0004 | 0x0000_0020 | 0x0000_2000;
        if mode_or_attrs != 0 && (mode_or_attrs & 0xF000 == 0) && (mode_or_attrs & 0x0000_0010 == 0) {
            let win_attrs = mode_or_attrs & SETTABLE_WIN_MASK;
            if win_attrs != 0 {
                unsafe {
                    SetFileAttributesW(wide.as_ptr(), win_attrs);
                }
            }
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if mode_or_attrs != 0 {
            let perm = fs::Permissions::from_mode(mode_or_attrs & 0o7777);
            let _ = fs::set_permissions(path, perm);
        }
        if mtime_secs > 0 {
            if let Ok(f) = File::options().write(true).open(path) {
                let sys_time = std::time::UNIX_EPOCH + Duration::from_secs(mtime_secs);
                let _ = f.set_times(std::fs::FileTimes::new().set_modified(sys_time));
            }
        }
    }
}

/// Formats a Unix epoch timestamp into UTC civil date YYYY-MM-DD HH:MM:SS without external dependencies.
pub fn format_unix_timestamp(secs: u64) -> String {
    if secs == 0 || secs > 253402300799 {
        return "--".into();
    }
    let days = (secs / 86400) as i64;
    let time_of_day = (secs % 86400) as u32;
    let hours = time_of_day / 3600;
    let minutes = (time_of_day % 3600) / 60;
    let seconds = time_of_day % 60;
    let z = days + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = (z - era * 146097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", y, m, d, hours, minutes, seconds)
}

// ============================================================================
// 7. MULTI-VOLUME, STANDALONE SFX EXECUTABLE & CONTAINER PARSING
// ============================================================================

#[inline(always)]
fn parse_u16_le(buf: &[u8], off: usize) -> io::Result<u16> {
    let s = buf.get(off..off + 2).ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "Truncated u16"))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

#[inline(always)]
fn parse_u32_le(buf: &[u8], off: usize) -> io::Result<u32> {
    let s = buf.get(off..off + 4).ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "Truncated u32"))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline(always)]
fn parse_u64_le(buf: &[u8], off: usize) -> io::Result<u64> {
    let s = buf.get(off..off + 8).ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "Truncated u64"))?;
    Ok(u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

pub fn detect_embedded_sfx_self() -> Option<PathBuf> {
    let exe_path = env::current_exe().ok()?;
    let mut f = open_file_sequential(&exe_path).ok()?;
    let len = f.metadata().ok()?.len();
    if len >= 64 && f.seek(SeekFrom::End(-24)).is_ok() {
        let mut tail = [0u8; 24];
        if f.read_exact(&mut tail).is_ok() && &tail[16..24] == SFX_TRAILER_MAGIC {
            let start = u64::from_le_bytes([tail[0], tail[1], tail[2], tail[3], tail[4], tail[5], tail[6], tail[7]]);
            let end = u64::from_le_bytes([tail[8], tail[9], tail[10], tail[11], tail[12], tail[13], tail[14], tail[15]]);
            if start < end && end <= len - 24 && end - start >= 64 {
                return Some(exe_path);
            }
        }
    }
    let stem = exe_path.file_stem()?.to_string_lossy();
    let parent = exe_path.parent()?;
    // Multi-volume SFX launchers are clean copies of the host executable with
    // their payload in a companion `.oxz.001` series. (Single-file SFX
    // executables are recognised by their trailer above.)
    let companion_split = parent.join(format!("{}.oxz.001", stem));
    if companion_split.is_file() {
        return Some(companion_split);
    }
    None
}

fn read_clean_sfx_stub_binary() -> io::Result<Vec<u8>> {
    let exe_path = env::current_exe()?;
    let mut exe_bytes = fs::read(&exe_path)?;
    if exe_bytes.len() >= 48 && &exe_bytes[exe_bytes.len() - 8..] == SFX_TRAILER_MAGIC {
        let start = parse_u64_le(&exe_bytes, exe_bytes.len() - 24)? as usize;
        let end = parse_u64_le(&exe_bytes, exe_bytes.len() - 16)? as usize;
        // Strict SFX geometry validation:
        // Must leave at least 1 KiB for valid executable headers, ensure payload >= 64 bytes,
        // and verify start and end bounds within the physical binary.
        if start >= 1024
            && start < end
            && end <= exe_bytes.len().saturating_sub(24)
            && (end - start) >= 64
        {
            exe_bytes.truncate(start);
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Corrupt SFX executable trailer geometry detected while preparing stub",
            ));
        }
    }
    // Basic executable sanity check: verify MZ (PE) or ELF magic
    if exe_bytes.len() >= 2 && !exe_bytes.starts_with(b"MZ") && !exe_bytes.starts_with(b"\x7FELF") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Host executable binary missing valid executable signature (MZ/ELF)",
        ));
    }
    Ok(exe_bytes)
}

fn resolve_sfx_output_path(out_archive: &Path) -> PathBuf {
    let s = out_archive.to_string_lossy();
    if s.to_ascii_lowercase().ends_with(".exe") {
        out_archive.to_path_buf()
    } else if s.to_ascii_lowercase().ends_with(".oxz") || s.to_ascii_lowercase().ends_with(".zip") {
        PathBuf::from(format!("{}.exe", &s[..s.len() - 4]))
    } else if s.to_ascii_lowercase().ends_with(".7z") {
        PathBuf::from(format!("{}.exe", &s[..s.len() - 3]))
    } else {
        PathBuf::from(format!("{}.exe", s))
    }
}

fn normalize_split_stem(out_archive: &Path) -> String {
    let s = out_archive.to_string_lossy();
    if s.len() > 4 {
        let suffix = &s[s.len() - 4..];
        if suffix.starts_with('.') && suffix[1..].chars().all(|c| c.is_ascii_digit()) {
            return s[..s.len() - 4].to_string();
        }
    }
    s.to_string()
}

#[inline]
fn is_dos_device_name(name: &str) -> bool {
    let stem = match name.find('.') {
        Some(idx) => &name[..idx],
        None => name,
    };
    // Windows also trims trailing spaces/dots from the base name before
    // matching reserved device names (for example "CON .txt").
    let s = stem.trim_end_matches([' ', '.']).to_ascii_uppercase();
    matches!(
        s.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

// Disallow paths that resolve to empty, DOS device names, trailing dots/spaces, or directory traversal
pub fn sanitize_archive_path(raw: &str) -> io::Result<PathBuf> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Illegal empty or NUL path"));
    }
    let mut clean = PathBuf::new();
    for comp in Path::new(&raw.replace('\\', "/")).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.is_empty()
                    || s.contains(':')
                    || s.ends_with('.')
                    || s.ends_with(' ')
                    || is_dos_device_name(&s)
                {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "Unsafe path segment or reserved device name"));
                }
                clean.push(seg);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "Blocked path traversal"));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Archive entry path resolved to empty"));
    }
    Ok(clean)
}

pub struct VirtualVolumeStream {
    mmaps: Vec<ReadOnlyMmap>,
    cumulative_offsets: Vec<u64>,
    pub total_len: u64,
}

impl VirtualVolumeStream {
    pub fn open(paths: &[PathBuf]) -> io::Result<Self> {
        let mut mmaps = Vec::with_capacity(paths.len());
        let mut offsets = Vec::with_capacity(paths.len());
        let mut cur = 0u64;
        for p in paths {
            let f = open_file_sequential(p)?;
            let len = f.metadata()?.len();
            offsets.push(cur);
            cur += len;
            mmaps.push(ReadOnlyMmap::from_file(&f, len as usize)?);
        }
        Ok(Self { mmaps, cumulative_offsets: offsets, total_len: cur })
    }

    // Guard against zero-byte slices/volumes causing an infinite loop
    pub fn read_range(&self, offset: u64, len: usize, scratch: &mut Vec<u8>) -> io::Result<()> {
        if offset.saturating_add(len as u64) > self.total_len {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Volume EOF reached"));
        }
        scratch.clear();
        scratch.reserve(len);
        let mut rem = len;
        let mut cur = offset;
        while rem > 0 {
            let idx = match self.cumulative_offsets.binary_search(&cur) {
                Ok(i) => i,
                Err(i) => i.saturating_sub(1),
            };
            let v_start = self.cumulative_offsets[idx];
            let v_slice = self.mmaps[idx].as_slice();
            let local_off = (cur - v_start) as usize;
            let avail = v_slice.len().saturating_sub(local_off);
            if avail == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Virtual volume segment read stalled (empty or corrupt split volume)",
                ));
            }
            let take = rem.min(avail);
            scratch.extend_from_slice(&v_slice[local_off..local_off + take]);
            cur += take as u64;
            rem -= take;
        }
        Ok(())
    }
}

enum ArchiveContainerBacking {
    Mapped {
        stream: VirtualVolumeStream,
        base_offset: u64,
        container_len: u64,
    },
    EncryptedMapped {
        stream: VirtualVolumeStream,
        base_offset: u64,
        container_len: u64,
        key: [u8; 32],
        nonce: [u8; 12],
    },
}

impl Drop for ArchiveContainerBacking {
    fn drop(&mut self) {
        if let Self::EncryptedMapped { key, .. } = self {
            zeroize_bytes(key);
        }
    }
}

impl ArchiveContainerBacking {
    #[inline]
    fn len(&self) -> u64 {
        match self {
            Self::Mapped { container_len, .. } => *container_len,
            Self::EncryptedMapped { container_len, .. } => *container_len,
        }
    }

    fn read_slice_into(&self, offset: u64, len: usize, scratch: &mut Vec<u8>) -> io::Result<()> {
        match self {
            Self::Mapped {
                stream,
                base_offset,
                container_len,
            } => {
                if offset.saturating_add(len as u64) > *container_len {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Container slice out of bounds"));
                }
                stream.read_range(base_offset + offset, len, scratch)
            }
            Self::EncryptedMapped {
                stream,
                base_offset,
                container_len,
                key,
                nonce,
            } => {
                if offset.saturating_add(len as u64) > *container_len {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Container slice out of bounds"));
                }
                stream.read_range(base_offset + offset, len, scratch)?;
                if offset < 16 {
                    let unenc_len = ((16 - offset) as usize).min(scratch.len());
                    if unenc_len < scratch.len() {
                        chacha20_xor_slice_at(key, nonce, 0, &mut scratch[unenc_len..]);
                    }
                } else {
                    let rel = offset - 16;
                    chacha20_xor_slice_at(key, nonce, rel, scratch);
                }
                Ok(())
            }
        }
    }
}

pub fn resolve_volume_series(target: &Path) -> io::Result<Vec<PathBuf>> {
    let name = target.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if let Some(pos) = name.rfind('.') {
        let ext = &name[pos + 1..];
        if ext.len() >= 3 && ext.chars().all(|c| c.is_ascii_digit()) {
            let stem = &name[..pos];
            let parent = target.parent().unwrap_or_else(|| Path::new("."));
            let mut vols = Vec::new();
            for i in 1..=99_999 {
                let candidate = parent.join(format!("{}.{:03}", stem, i));
                if candidate.is_file() { vols.push(candidate); } else { break; }
            }
            if !vols.is_empty() {
                return Ok(vols);
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("First volume '{}.001' not found for split archive series", stem),
                ));
            }
        }
    }
    if target.is_file() {
        Ok(vec![target.to_path_buf()])
    } else {
        let parent = target.parent().unwrap_or_else(|| Path::new("."));
        let candidate_001 = parent.join(format!("{}.001", name));
        if candidate_001.is_file() {
            let mut vols = Vec::new();
            for i in 1..=99_999 {
                let candidate = parent.join(format!("{}.{:03}", name, i));
                if candidate.is_file() { vols.push(candidate); } else { break; }
            }
            if !vols.is_empty() {
                return Ok(vols);
            }
        }
        Err(io::Error::new(io::ErrorKind::NotFound, format!("Archive file or volume series '{}' not found", target.display())))
    }
}

fn parse_oxz_manifest_from_backing(
    backing: &ArchiveContainerBacking,
    volume_paths: Vec<PathBuf>,
    total_archive_bytes: u64,
    recovery_bytes: u64,
    is_sfx: bool,
    is_encrypted: bool,
) -> io::Result<ArchiveManifest> {
    let clen = backing.len();
    if clen < 72 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Truncated OXZ container"));
    }
    let mut hdr = Vec::new();
    backing.read_slice_into(0, 16, &mut hdr)?;
    let is_v3 = &hdr[0..8] == MAGIC_HEADER;
    if !is_v3 && &hdr[0..8] != LEGACY_MAGIC_HEADER {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Invalid OXIDEX header (run FEC repair)"));
    }
    let block_size = parse_u32_le(&hdr, 8)? as usize;
    let num_blocks = parse_u32_le(&hdr, 12)? as usize;
    if block_size == 0 || block_size > 64 * 1024 * 1024 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Invalid super-block size"));
    }
    let ftr_start = clen - 52;
    let mut ftr = Vec::new();
    backing.read_slice_into(ftr_start, 52, &mut ftr)?;
    if &ftr[44..52] != FOOTER_MAGIC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Invalid OXIDEND2 footer (run FEC repair)"));
    }
    let man_off = parse_u64_le(&ftr, 0)?;
    let man_len = parse_u32_le(&ftr, 8)? as usize;
    let mut expected_hash = [0u8; 32];
    expected_hash.copy_from_slice(&ftr[12..44]);
    if man_off < 16 || man_off.saturating_add(man_len as u64) > ftr_start {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Corrupt manifest offset"));
    }
    let mut man_buf = Vec::new();
    backing.read_slice_into(man_off, man_len, &mut man_buf)?;
    if blake3_hash(&man_buf) != expected_hash {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Manifest BLAKE3 failure (run FEC repair)"));
    }
    let mut cur = 0usize;
    let num_files = parse_u32_le(&man_buf, cur)? as usize;
    cur += 4;
    let max_possible_files = (man_buf.len().saturating_sub(cur)) / 50;
    let mut files = Vec::with_capacity(num_files.min(max_possible_files));
    let entry_meta_len = if is_v3 { 60 } else { 48 };
    for _ in 0..num_files {
        let p_len = parse_u16_le(&man_buf, cur)? as usize;
        cur += 2;
        if cur + p_len + entry_meta_len > man_buf.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Truncated file entry"));
        }
        let rel_p = String::from_utf8_lossy(&man_buf[cur..cur + p_len]).to_string();
        cur += p_len;
        let sz = parse_u64_le(&man_buf, cur)?; cur += 8;
        let off = parse_u64_le(&man_buf, cur)?; cur += 8;
        let mut f_hash = [0u8; 32];
        f_hash.copy_from_slice(&man_buf[cur..cur + 32]);
        cur += 32;
        let (mtime_secs, mode_or_attrs) = if is_v3 {
            let mt = parse_u64_le(&man_buf, cur)?; cur += 8;
            let mo = parse_u32_le(&man_buf, cur)?; cur += 4;
            (mt, mo)
        } else {
            (0, 0)
        };
        files.push(FileEntry {
            rel_path: rel_p,
            uncompressed_size: sz,
            solid_offset: off,
            blake3_hash: f_hash,
            legacy_crc32: 0,
            mtime_secs,
            mode_or_attrs,
        });
    }
    let max_possible_blocks = (man_buf.len().saturating_sub(cur)) / 50;
    let mut blocks = Vec::with_capacity(num_blocks.min(max_possible_blocks));
    for _ in 0..num_blocks {
        if cur + 50 > man_buf.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Truncated block descriptor"));
        }
        let (filter, has_dict_carry) = TransformFilter::from_wire(man_buf[cur])?; cur += 1;
        let codec = CodecId::from_u8(man_buf[cur])?; cur += 1;
        let u_sz = parse_u32_le(&man_buf, cur)?; cur += 4;
        let c_sz = parse_u32_le(&man_buf, cur)?; cur += 4;
        let off = parse_u64_le(&man_buf, cur)?; cur += 8;
        let mut b_hash = [0u8; 32];
        b_hash.copy_from_slice(&man_buf[cur..cur + 32]);
        cur += 32;
        if u_sz as usize > block_size {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Block size exceeds super-block size"));
        }
        blocks.push(BlockDescriptor {
            filter,
            has_dict_carry,
            codec,
            uncompressed_size: u_sz,
            compressed_size: c_sz,
            solid_stream_offset: off,
            blake3_hash: b_hash,
        });
    }
    let total_uncompressed_stream: u64 = blocks.iter().map(|b| b.uncompressed_size as u64).sum();
    for f in &files {
        let end_off = f
            .solid_offset
            .checked_add(f.uncompressed_size)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "File solid offset overflow"))?;
        if end_off > total_uncompressed_stream {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "File exceeds solid stream bounds"));
        }
    }
    for (b_idx, bd) in blocks.iter().enumerate() {
        let end_stream = bd
            .solid_stream_offset
            .checked_add(bd.compressed_size as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Block stream offset overflow"))?;
        if end_stream > man_off {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Block payload overlaps manifest"));
        }
        if bd.has_dict_carry && (b_idx == 0 || bd.filter != TransformFilter::Raw) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Invalid dictionary carry-over flag"));
        }
    }
    Ok(ArchiveManifest {
        format: ArchiveFormat::Oxz,
        base_archive_path: volume_paths.first().cloned().unwrap_or_else(|| PathBuf::from("archive.oxz")),
        volume_paths,
        total_archive_bytes,
        recovery_bytes,
        block_size,
        is_sfx,
        is_encrypted,
        files,
        blocks,
    })
}

fn open_oxz_container_backing(
    target: &Path,
    password: Option<&str>,
) -> io::Result<(ArchiveContainerBacking, Vec<PathBuf>, u64, u64, bool, bool)> {
    let volume_paths = resolve_volume_series(target)?;
    let stream = VirtualVolumeStream::open(&volume_paths)?;
    let total_len = stream.total_len;
    if total_len < 64 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Truncated archive"));
    }
    let mut is_sfx = false;
    let mut archive_start = 0u64;
    let mut archive_end = total_len;
    if total_len >= 48 {
        let mut sfx_tail = Vec::new();
        stream.read_range(total_len - 24, 24, &mut sfx_tail)?;
        if &sfx_tail[16..24] == SFX_TRAILER_MAGIC {
            archive_start = parse_u64_le(&sfx_tail, 0)?;
            archive_end = parse_u64_le(&sfx_tail, 8)?;
            if archive_start >= archive_end || archive_end > total_len - 24 || archive_end - archive_start < 64 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "Corrupt SFX trailer geometry"));
            }
            is_sfx = true;
        }
    }
    let mut tail = Vec::new();
    stream.read_range(archive_end - 16, 16, &mut tail)?;
    let (protected_len, recovery_bytes) = if &tail[8..16] == RECOVERY_MAGIC {
        let total_rec = parse_u64_le(&tail, 0)?;
        let rec_start = archive_end
            .checked_sub(total_rec)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Corrupt recovery trailer offset"))?;
        if total_rec < 80 || rec_start < archive_start + 64 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Corrupt recovery record bounds"));
        }
        let mut hdr = Vec::new();
        stream.read_range(rec_start, 64, &mut hdr)?;
        (parse_u64_le(&hdr, 8)?, total_rec)
    } else {
        (archive_end - archive_start, 0)
    };
    if protected_len < 64 || archive_start.saturating_add(protected_len) > archive_end {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Corrupt protected payload length"));
    }
    let mut magic_probe = Vec::new();
    stream.read_range(archive_start, 8, &mut magic_probe)?;
    let is_encrypted =
        magic_probe.as_slice() == ENCRYPTED_MAGIC || magic_probe.as_slice() == LEGACY_ENCRYPTED_MAGIC;
    if is_encrypted {
        if protected_len < 68 + 16 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Truncated encrypted container"));
        }
        let pass = password
            .filter(|p| !p.is_empty())
            .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "Archive is encrypted — enter password to unlock"))?;

        let mut enc_hdr = Vec::new();
        stream.read_range(archive_start, 68, &mut enc_hdr)?;
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&enc_hdr[8..24]);
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&enc_hdr[24..36]);
        let expected_mac = &enc_hdr[36..68];

        let key = derive_key_blake3(pass.as_bytes(), &salt, 60_000);
        let ciphertext_len = protected_len - 68;

        // Bounded O(1) RAM streaming BLAKE3 keyed MAC verification across virtual volume streams
        let mut hasher = blake3::Hasher::new_keyed(&key);
        let mut cur = archive_start + 68;
        let end = archive_start + protected_len;
        let mut chunk = vec![0u8; 1024 * 1024];
        const MAC_BUF_SIZE: u64 = 1024 * 1024;
        while cur < end {
            let take = (end - cur).min(MAC_BUF_SIZE) as usize;
            stream.read_range(cur, take, &mut chunk)?;
            hasher.update(&chunk[..take]);
            cur += take as u64;
        }
        zeroize_bytes(&mut chunk);
        let computed_mac = *hasher.finalize().as_bytes();
        if !constant_time_eq_32(expected_mac, &computed_mac) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "Invalid password — please try again"));
        }

        Ok((
            ArchiveContainerBacking::EncryptedMapped {
                stream,
                base_offset: archive_start + 68,
                container_len: ciphertext_len,
                key: *key,
                nonce,
            },
            volume_paths,
            total_len,
            recovery_bytes,
            is_sfx,
            true,
        ))
    } else {
        Ok((
            ArchiveContainerBacking::Mapped {
                stream,
                base_offset: archive_start,
                container_len: protected_len,
            },
            volume_paths,
            total_len,
            recovery_bytes,
            is_sfx,
            false,
        ))
    }
}

pub fn read_archive_manifest(target: &Path, password: Option<&str>) -> io::Result<ArchiveManifest> {
    let fmt = ArchiveFormat::detect_from_path(target);
    match fmt {
        ArchiveFormat::Zip => read_zip_manifest(target, password),
        ArchiveFormat::SevenZ => read_7z_manifest(target, password),
        ArchiveFormat::Rar => read_rar_manifest(target, password),
        ArchiveFormat::Tar | ArchiveFormat::TarGz | ArchiveFormat::TarXz | ArchiveFormat::TarZst => {
            read_tar_manifest(target, fmt)
        }
        ArchiveFormat::Oxz => {
            let (backing, volume_paths, total_len, recovery_bytes, is_sfx, is_encrypted) =
                open_oxz_container_backing(target, password)?;
            parse_oxz_manifest_from_backing(&backing, volume_paths, total_len, recovery_bytes, is_sfx, is_encrypted)
        }
    }
}

// ============================================================================
// 7B. STANDARD .ZIP AND .7Z COMPATIBILITY BACKENDS (WITH PASSWORD DIALOG AUTH)
// ============================================================================

fn read_zip_manifest(target: &Path, password: Option<&str>) -> io::Result<ArchiveManifest> {
    let f = open_file_sequential(target)?;
    let total_bytes = f.metadata()?.len();
    let mut archive = zip::ZipArchive::new(BufReader::new(f))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("ZIP open error: {}", e)))?;
    let mut files = Vec::with_capacity(archive.len());
    let mut is_encrypted = false;
    let mut first_encrypted_idx: Option<usize> = None;
    for i in 0..archive.len() {
        let entry = archive
            .by_index_raw(i)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("ZIP entry error: {}", e)))?;
        if entry.encrypted() {
            is_encrypted = true;
            if first_encrypted_idx.is_none() && !entry.is_dir() {
                first_encrypted_idx = Some(i);
            }
        }
        if entry.is_dir() {
            continue;
        }
        let mtime_secs = entry.last_modified().map(|dt| zip_datetime_to_unix(&dt)).unwrap_or(0);
        let mode_or_attrs = entry.unix_mode().unwrap_or(0);
        files.push(FileEntry {
            rel_path: entry.name().replace('\\', "/"),
            uncompressed_size: entry.size(),
            solid_offset: i as u64,
            blake3_hash: [0u8; 32],
            legacy_crc32: entry.crc32(),
            mtime_secs,
            mode_or_attrs,
        });
    }
    if is_encrypted {
        let pwd = password
            .filter(|p| !p.is_empty())
            .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "ZIP archive is encrypted — enter password to unlock"))?;
        if let Some(enc_idx) = first_encrypted_idx {
            let mut dec_entry = archive
                .by_index_decrypt(enc_idx, pwd.as_bytes())
                .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "Invalid ZIP password — please try again"))?;
            let mut probe = [0u8; 64];
            let _ = dec_entry
                .read(&mut probe)
                .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "Invalid ZIP password — please try again"))?;
        }
    }
    Ok(ArchiveManifest {
        format: ArchiveFormat::Zip,
        base_archive_path: target.to_path_buf(),
        volume_paths: vec![target.to_path_buf()],
        total_archive_bytes: total_bytes,
        recovery_bytes: 0,
        block_size: 0,
        is_sfx: false,
        is_encrypted,
        files,
        blocks: Vec::new(),
    })
}


fn read_7z_manifest(target: &Path, password: Option<&str>) -> io::Result<ArchiveManifest> {
    let f = open_file_sequential(target)?;
    let total_bytes = f.metadata()?.len();
    let has_nonempty_pwd = password.map(|p| !p.is_empty()).unwrap_or(false);
    let pwd = password
        .filter(|p| !p.is_empty())
        .map(sevenz_rust2::Password::from)
        .unwrap_or_else(sevenz_rust2::Password::empty);
    let archive = match sevenz_rust2::Archive::open_with_password(target, &pwd) {
        Ok(a) => a,
        Err(e) => {
            let msg = e.to_string();
            if matches!(e, sevenz_rust2::Error::PasswordRequired)
                || msg.contains("Password")
                || msg.contains("password")
                || msg.contains("Decrypt")
                || msg.contains("decrypt")
            {
                let prompt_msg = if has_nonempty_pwd {
                    "Invalid 7z password — please try again"
                } else {
                    "7z archive is encrypted — enter password to unlock"
                };
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, prompt_msg));
            }
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("7z open error: {}", e)));
        }
    };
    let stream_encrypted = archive.folders.iter().any(|folder| {
        folder
            .coders
            .iter()
            .any(|coder| coder.decompression_method_id() == [0x06, 0xF1, 0x07, 0x01])
    });
    if stream_encrypted && !has_nonempty_pwd {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "7z archive streams are AES-encrypted — enter password to unlock",
        ));
    }
    let mut files = Vec::new();
    for (idx, entry) in archive.files.iter().enumerate() {
        if entry.is_directory {
            continue;
        }
        let mode_or_attrs = entry.windows_attributes;
        files.push(FileEntry {
            rel_path: entry.name.replace('\\', "/"),
            uncompressed_size: entry.size,
            solid_offset: idx as u64,
            blake3_hash: [0u8; 32],
            legacy_crc32: entry.crc as u32,
            mtime_secs: 0,
            mode_or_attrs,
        });
    }
    Ok(ArchiveManifest {
        format: ArchiveFormat::SevenZ,
        base_archive_path: target.to_path_buf(),
        volume_paths: vec![target.to_path_buf()],
        total_archive_bytes: total_bytes,
        recovery_bytes: 0,
        block_size: 0,
        is_sfx: false,
        is_encrypted: stream_encrypted,
        files,
        blocks: Vec::new(),
    })
}

fn compress_zip_pipeline(
    staged_files: &[(PathBuf, String, u64)],
    out_archive: &Path,
    preset: CompressionPreset,
    password: Option<&str>,
    dst_profile: &HardwareStorageProfile,
    telem: &Arc<PipelineTelemetry>,
    tx: &SyncSender<WorkerEvent>,
    t0: Instant,
) -> io::Result<ArchiveManifest> {
    if let Some(parent) = out_archive.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let out_f = create_output_file_for_profile(out_archive, dst_profile)?;
    let mut zip_w = zip::ZipWriter::new(BufWriter::with_capacity(
        dst_profile.writer_buffer_bytes.min(4 * 1024 * 1024),
        out_f,
    ));
    let method = match preset {
        CompressionPreset::Store => zip::CompressionMethod::Stored,
        _ => zip::CompressionMethod::Deflated,
    };
    let level = match preset {
        CompressionPreset::Store => None,
        CompressionPreset::FastZstd => Some(3),
        CompressionPreset::BalancedZstd => Some(6),
        CompressionPreset::UltraHybridRace => Some(9),
    };
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(method)
        .compression_level(level)
        .large_file(true);
    let mut manifest_files = Vec::with_capacity(staged_files.len());
    let mut buf = vec![0u8; 1024 * 1024];
    for (idx, (abs_p, rel_p, _)) in staged_files.iter().enumerate() {
        if telem.cancelled.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "Operation cancelled by user"));
        }
        let _ = tx.send(WorkerEvent::Phase(
            "Standard ZIP Packaging".into(),
            format!("Compressing: {}", rel_p),
        ));
        let norm_zip_path = rel_p.replace('\\', "/");
        let file_opts = match password {
            Some(pwd) if !pwd.is_empty() => {
                opts.with_aes_encryption(zip::AesMode::Aes256, pwd)
            }
            _ => opts,
        };
        zip_w
            .start_file(&norm_zip_path, file_opts)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("ZIP start_file error: {}", e)))?;
        let mut src_f = open_file_sequential(abs_p)?;
        let mut f_size = 0u64;
        loop {
            let n = src_f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            zip_w.write_all(&buf[..n])?;
            f_size += n as u64;
            telem.bytes_ingested.fetch_add(n as u64, Ordering::Relaxed);
            telem.bytes_processed.fetch_add(n as u64, Ordering::Relaxed);
        }
        telem.files_processed.store(idx + 1, Ordering::Relaxed);
        manifest_files.push(FileEntry {
            rel_path: rel_p.clone(),
            uncompressed_size: f_size,
            solid_offset: idx as u64,
            blake3_hash: [0u8; 32],
            legacy_crc32: 0,
            mtime_secs: 0,
            mode_or_attrs: 0,
        });
    }
    let mut finished_buf = zip_w
        .finish()
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("ZIP finish error: {}", e)))?;
    finished_buf.flush()?;
    let final_size = fs::metadata(out_archive)?.len();
    telem.bytes_written.store(final_size, Ordering::Release);
    let total_in = telem.bytes_processed.load(Ordering::Acquire);
    let elapsed = t0.elapsed().as_secs_f64().max(1e-6);
    let summary = format!(
        "Done (ZIP) — Packed {} files ({} -> {} | {:.2}:1) in {:.2}s ({:.1} MB/s)",
        manifest_files.len(),
        format_bytes(total_in),
        format_bytes(final_size),
        total_in as f64 / final_size.max(1) as f64,
        elapsed,
        (total_in as f64 / (1024.0 * 1024.0)) / elapsed
    );
    let _ = tx.send(WorkerEvent::Log(summary.clone()));
    let _ = tx.send(WorkerEvent::OperationFinished {
        summary,
        elapsed_secs: elapsed,
    });
    Ok(ArchiveManifest {
        format: ArchiveFormat::Zip,
        base_archive_path: out_archive.to_path_buf(),
        volume_paths: vec![out_archive.to_path_buf()],
        total_archive_bytes: final_size,
        recovery_bytes: 0,
        block_size: 0,
        is_sfx: false,
        is_encrypted: password.is_some_and(|p| !p.is_empty()),
        files: manifest_files,
        blocks: Vec::new(),
    })
}

fn compress_7z_pipeline(
    staged_files: &[(PathBuf, String, u64)],
    out_archive: &Path,
    password: Option<&str>,
    telem: &Arc<PipelineTelemetry>,
    tx: &SyncSender<WorkerEvent>,
    t0: Instant,
) -> io::Result<ArchiveManifest> {
    if let Some(parent) = out_archive.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut sz = sevenz_rust2::SevenZWriter::create(out_archive)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("7z create error: {}", e)))?;
    if let Some(pwd) = password.filter(|p| !p.is_empty()) {
        sz.set_content_methods(vec![
            sevenz_rust2::AesEncoderOptions::new(sevenz_rust2::Password::from(pwd)).into(),
            sevenz_rust2::SevenZMethod::LZMA2.into(),
        ]);
    }
    let mut manifest_files = Vec::with_capacity(staged_files.len());
    for (idx, (abs_p, rel_p, sz_est)) in staged_files.iter().enumerate() {
        if telem.cancelled.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "Operation cancelled by user"));
        }
        let _ = tx.send(WorkerEvent::Phase(
            "Standard 7-Zip (LZMA2) Packaging".into(),
            format!("Compressing: {}", rel_p),
        ));
        let norm_7z_path = rel_p.replace('\\', "/");
        let entry = sevenz_rust2::SevenZArchiveEntry::from_path(abs_p, norm_7z_path);
        let src_f = open_file_sequential(abs_p)?;
        sz.push_archive_entry(entry, Some(src_f))
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("7z push error: {}", e)))?;
        telem.bytes_ingested.fetch_add(*sz_est, Ordering::Relaxed);
        telem.bytes_processed.fetch_add(*sz_est, Ordering::Relaxed);
        telem.files_processed.store(idx + 1, Ordering::Relaxed);
        manifest_files.push(FileEntry {
            rel_path: rel_p.clone(),
            uncompressed_size: *sz_est,
            solid_offset: idx as u64,
            blake3_hash: [0u8; 32],
            legacy_crc32: 0,
            mtime_secs: 0,
            mode_or_attrs: 0,
        });
    }
    sz.finish()
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("7z finish error: {}", e)))?;
    let final_size = fs::metadata(out_archive)?.len();
    telem.bytes_written.store(final_size, Ordering::Release);
    let total_in = telem.bytes_processed.load(Ordering::Acquire);
    let elapsed = t0.elapsed().as_secs_f64().max(1e-6);
    let summary = format!(
        "Done (7z) — Packed {} files ({} -> {} | {:.2}:1) in {:.2}s ({:.1} MB/s)",
        manifest_files.len(),
        format_bytes(total_in),
        format_bytes(final_size),
        total_in as f64 / final_size.max(1) as f64,
        elapsed,
        (total_in as f64 / (1024.0 * 1024.0)) / elapsed
    );
    let _ = tx.send(WorkerEvent::Log(summary.clone()));
    let _ = tx.send(WorkerEvent::OperationFinished {
        summary,
        elapsed_secs: elapsed,
    });
    Ok(ArchiveManifest {
        format: ArchiveFormat::SevenZ,
        base_archive_path: out_archive.to_path_buf(),
        volume_paths: vec![out_archive.to_path_buf()],
        total_archive_bytes: final_size,
        recovery_bytes: 0,
        block_size: 0,
        is_sfx: false,
        is_encrypted: password.map(|p| !p.is_empty()).unwrap_or(false),
        files: manifest_files,
        blocks: Vec::new(),
    })
}

// Filter entries before attempting decryption so unselected encrypted files don't block extraction
fn zip_datetime_to_unix(dt: &zip::DateTime) -> u64 {
    let y = dt.year() as i64;
    let m = dt.month() as u32;
    let d = dt.day() as u32;
    let h = dt.hour() as u32;
    let min = dt.minute() as u32;
    let s = dt.second() as u32;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || h > 23 || min > 59 || s > 59 {
        return 0;
    }
    if y >= 1970 {
        let mut days: i64 = 0;
        for yr in 1970..y {
            let leap = (yr % 4 == 0 && yr % 100 != 0) || (yr % 400 == 0);
            days += if leap { 366 } else { 365 };
        }
        let days_in_months = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
        let is_cur_leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
        for mo in 1..m {
            let mut d_m = days_in_months[(mo - 1) as usize];
            if mo == 2 && is_cur_leap { d_m = 29; }
            days += d_m;
        }
        days += (d.saturating_sub(1)) as i64;
        (days as u64) * 86400 + (h as u64) * 3600 + (min as u64) * 60 + (s as u64)
    } else {
        0
    }
}

fn extract_zip_pipeline(
    archive_path: &Path,
    dest: &Path,
    selected: Option<&BTreeSet<String>>,
    verify_only: bool,
    password: Option<&str>,
    dst_profile: &HardwareStorageProfile,
    telem: &Arc<PipelineTelemetry>,
    tx: &SyncSender<WorkerEvent>,
    t0: Instant,
) -> io::Result<()> {
    let f = open_file_sequential(archive_path)?;
    let mut zip_r = zip::ZipArchive::new(BufReader::new(f))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("ZIP open error: {}", e)))?;
    let mut total_bytes = 0u64;
    let mut total_files = 0usize;
    for i in 0..zip_r.len() {
        if let Ok(entry) = zip_r.by_index_raw(i) {
            if entry.is_dir() {
                continue;
            }
            let norm = entry.name().replace('\\', "/");
            if !selection_allows(selected, &norm) {
                continue;
            }
            total_bytes += entry.size();
            total_files += 1;
        }
    }
    telem.total_bytes.store(total_bytes, Ordering::Release);
    telem.total_files.store(total_files, Ordering::Release);
    let mut extracted = 0usize;
    let mut buf = vec![0u8; 1024 * 1024];
    for i in 0..zip_r.len() {
        if telem.cancelled.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "Operation cancelled by user"));
        }
        let raw_entry = zip_r
            .by_index_raw(i)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("ZIP entry error: {}", e)))?;
        if raw_entry.is_dir() {
            continue;
        }
        let norm = raw_entry.name().replace('\\', "/");
        if !selection_allows(selected, &norm) {
            continue;
        }
        let is_entry_encrypted = raw_entry.encrypted();
        drop(raw_entry);

        let mut entry = if is_entry_encrypted {
            let pwd = password
                .filter(|p| !p.is_empty())
                .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "Password required to decrypt ZIP entry"))?;
            zip_r
                .by_index_decrypt(i, pwd.as_bytes())
                .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, format!("ZIP decrypt error: {}", e)))?
        } else {
            zip_r
                .by_index(i)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("ZIP decompress error: {}", e)))?
        };

        let _ = tx.send(WorkerEvent::Phase(
            if verify_only { "Verifying ZIP CRC32".into() } else { "Extracting ZIP Archive".into() },
            norm.clone(),
        ));
        let safe_rel = sanitize_archive_path(&norm)?;
        let mut out_w = if !verify_only {
            let p = dest.join(&safe_rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent)?;
            }
            Some(BufWriter::with_capacity(
                dst_profile.writer_buffer_bytes.min(1024 * 1024),
                create_output_file_for_profile(&p, dst_profile)?,
            ))
        } else {
            None
        };
        loop {
            let n = entry.read(&mut buf)?;
            if n == 0 {
                break;
            }
            if let Some(w) = out_w.as_mut() {
                w.write_all(&buf[..n])?;
            }
            telem.bytes_ingested.fetch_add(n as u64, Ordering::Relaxed);
            telem.bytes_processed.fetch_add(n as u64, Ordering::Relaxed);
        }
        let entry_mtime = entry.last_modified().map(|dt| zip_datetime_to_unix(&dt)).unwrap_or(0);
        let entry_mode = entry.unix_mode().unwrap_or(0);
        if let Some(mut w) = out_w {
            w.flush()?;
            drop(w);
            restore_file_metadata(&dest.join(&safe_rel), entry_mtime, entry_mode);
        }
        extracted += 1;
        telem.files_processed.store(extracted, Ordering::Relaxed);
    }
    let elapsed = t0.elapsed().as_secs_f64().max(1e-6);
    let summary = format!(
        "Done (ZIP) — {} {} files ({}) in {:.2}s ({:.1} MB/s)",
        if verify_only { "Verified" } else { "Extracted" },
        extracted,
        format_bytes(total_bytes),
        elapsed,
        (total_bytes as f64 / (1024.0 * 1024.0)) / elapsed
    );
    let _ = tx.send(WorkerEvent::Log(summary.clone()));
    let _ = tx.send(WorkerEvent::OperationFinished {
        summary,
        elapsed_secs: elapsed,
    });
    Ok(())
}

fn extract_7z_pipeline(
    archive_path: &Path,
    dest: &Path,
    selected: Option<&BTreeSet<String>>,
    verify_only: bool,
    password: Option<&str>,
    telem: &Arc<PipelineTelemetry>,
    tx: &SyncSender<WorkerEvent>,
    t0: Instant,
) -> io::Result<()> {
    let manifest = read_7z_manifest(archive_path, password)?;
    let mut total_bytes = 0u64;
    let mut total_files = 0usize;
    for f in &manifest.files {
        if !selection_allows(selected, &f.rel_path) {
            continue;
        }
        total_bytes += f.uncompressed_size;
        total_files += 1;
    }
    telem.total_bytes.store(total_bytes, Ordering::Release);
    telem.total_files.store(total_files, Ordering::Release);
    let pwd = password
        .filter(|p| !p.is_empty())
        .map(sevenz_rust2::Password::from)
        .unwrap_or_else(sevenz_rust2::Password::empty);
    let mut reader_7z = sevenz_rust2::SevenZReader::open(archive_path, pwd)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("7z open error: {}", e)))?;
    let mut extracted = 0usize;
    let sel_clone = selected.cloned();
    let telem_ref = Arc::clone(telem);
    let tx_ref = tx.clone();
    let dest_buf = dest.to_path_buf();

    // Skipped entries in a solid folder must be drained so the decoder stays
    // aligned for the next selected entry.
    fn drain_entry(
        reader: &mut dyn Read,
        telem: &Arc<PipelineTelemetry>,
    ) -> Result<(), sevenz_rust2::Error> {
        let mut sink = [0u8; 65536];
        loop {
            if telem.cancelled.load(Ordering::Relaxed) {
                return Err(sevenz_rust2::Error::other("Operation cancelled by user"));
            }
            match reader.read(&mut sink) {
                Ok(0) => return Ok(()),
                Ok(_) => {}
                Err(e) => return Err(sevenz_rust2::Error::other(e.to_string())),
            }
        }
    }

    reader_7z
        .for_each_entries(|entry, reader| {
            if telem_ref.cancelled.load(Ordering::Relaxed) {
                return Err(sevenz_rust2::Error::other("Operation cancelled by user"));
            }
            if entry.is_directory {
                drain_entry(reader, &telem_ref)?;
                return Ok(true);
            }
            let norm = entry.name.replace('\\', "/");
            if !selection_allows(sel_clone.as_ref(), &norm) {
                drain_entry(reader, &telem_ref)?;
                return Ok(true);
            }
            let _ = tx_ref.send(WorkerEvent::Phase(
                if verify_only { "Verifying 7z Stream".into() } else { "Extracting 7z Archive".into() },
                norm.clone(),
            ));
            let safe_rel = sanitize_archive_path(&norm)
                .map_err(|e| sevenz_rust2::Error::other(e.to_string()))?;
            let mut out_w = if !verify_only {
                let p = dest_buf.join(&safe_rel);
                if let Some(parent) = p.parent() {
                    fs::create_dir_all(parent).map_err(|e| sevenz_rust2::Error::other(e.to_string()))?;
                }
                let f = File::create(&p).map_err(|e| sevenz_rust2::Error::other(e.to_string()))?;
                Some(BufWriter::new(f))
            } else {
                None
            };
            let mut buf = [0u8; 65536];
            loop {
                let n = reader.read(&mut buf).map_err(|e| sevenz_rust2::Error::other(e.to_string()))?;
                if n == 0 {
                    break;
                }
                if let Some(ref mut w) = out_w {
                    w.write_all(&buf[..n]).map_err(|e| sevenz_rust2::Error::other(e.to_string()))?;
                }
                telem_ref.bytes_ingested.fetch_add(n as u64, Ordering::Relaxed);
                telem_ref.bytes_processed.fetch_add(n as u64, Ordering::Relaxed);
            }
            let entry_attrs = entry.windows_attributes;
            if let Some(mut w) = out_w {
                w.flush().map_err(|e| sevenz_rust2::Error::other(e.to_string()))?;
                drop(w);
                restore_file_metadata(&dest_buf.join(&safe_rel), 0, entry_attrs);
            }
            extracted += 1;
            telem_ref.files_processed.store(extracted, Ordering::Relaxed);
            Ok(true)
        })
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("7z extract error: {}", e)))?;
    let elapsed = t0.elapsed().as_secs_f64().max(1e-6);
    let summary = format!(
        "Done (7z) — {} {} files ({}) in {:.2}s ({:.1} MB/s)",
        if verify_only { "Verified" } else { "Extracted" },
        extracted,
        format_bytes(total_bytes),
        elapsed,
        (total_bytes as f64 / (1024.0 * 1024.0)) / elapsed
    );
    let _ = tx.send(WorkerEvent::Log(summary.clone()));
    let _ = tx.send(WorkerEvent::OperationFinished {
        summary,
        elapsed_secs: elapsed,
    });
    Ok(())
}

// ============================================================================
// 7C. RAR ARCHIVE BACKEND (READ-ONLY — STATICALLY LINKED UNRAR)
// ============================================================================

fn map_rar_error(err: unrar_ng::error::UnrarError) -> io::Error {
    use unrar_ng::error::Code;
    match err.code {
        Code::MissingPassword => io::Error::new(
            io::ErrorKind::PermissionDenied,
            "RAR archive is encrypted — enter password to unlock",
        ),
        Code::BadPassword => io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Invalid RAR password — please try again",
        ),
        Code::BadArchive | Code::UnknownFormat => io::Error::new(
            io::ErrorKind::InvalidData,
            format!("RAR open error: {}", err),
        ),
        Code::BadData => io::Error::new(
            io::ErrorKind::InvalidData,
            format!("RAR data error: {}", err),
        ),
        Code::EOpen => io::Error::new(
            io::ErrorKind::NotFound,
            format!("RAR open error: {}", err),
        ),
        _ => io::Error::new(io::ErrorKind::Other, format!("RAR error: {}", err)),
    }
}

fn rar_open<'a>(path: &'a Path, password: Option<&'a str>) -> unrar_ng::Archive<'a> {
    match password {
        Some(pwd) if !pwd.is_empty() => unrar_ng::Archive::with_password(path, pwd),
        _ => unrar_ng::Archive::new(path),
    }
}

fn civil_to_unix_days(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if month > 2 { month - 3 } else { month + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + (day as u64);
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy - 1;
    era * 146097 + doe as i64 - 719468
}

fn dos_time_to_unix(dos_time: u32) -> u64 {
    if dos_time == 0 {
        return 0;
    }
    let second = ((dos_time & 0x1F) * 2) as u32;
    let minute = ((dos_time >> 5) & 0x3F) as u32;
    let hour = ((dos_time >> 11) & 0x1F) as u32;
    let day = ((dos_time >> 16) & 0x1F) as u32;
    let month = ((dos_time >> 21) & 0x0F) as u32;
    let year = (((dos_time >> 25) & 0x7F) + 1980) as i64;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return 0;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month = [31u32, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let max_day = days_in_month[(month - 1) as usize] + u32::from(month == 2 && leap);
    if day > max_day {
        return 0;
    }
    let days = civil_to_unix_days(year, month, day);
    if days < 0 {
        return 0;
    }
    (days as u64) * 86400 + hour as u64 * 3600 + minute as u64 * 60 + second as u64
}

fn read_rar_manifest(target: &Path, password: Option<&str>) -> io::Result<ArchiveManifest> {
    if !target.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("RAR archive '{}' not found", target.display()),
        ));
    }
    let archive = rar_open(target, password);
    let open = archive.open_for_listing().map_err(map_rar_error)?;
    let mut files = Vec::new();
    let mut is_encrypted = false;
    for entry in open {
        let entry = entry.map_err(map_rar_error)?;
        if entry.is_encrypted() {
            is_encrypted = true;
        }
        if entry.is_directory() {
            continue;
        }
        files.push(FileEntry {
            rel_path: entry.filename.to_string_lossy().replace('\\', "/"),
            uncompressed_size: entry.unpacked_size,
            solid_offset: files.len() as u64,
            blake3_hash: [0u8; 32],
            legacy_crc32: entry.file_crc,
            mtime_secs: dos_time_to_unix(entry.file_time),
            mode_or_attrs: entry.file_attr,
        });
    }
    let total_archive_bytes = fs::metadata(target)?.len();
    Ok(ArchiveManifest {
        format: ArchiveFormat::Rar,
        base_archive_path: target.to_path_buf(),
        volume_paths: vec![target.to_path_buf()],
        total_archive_bytes,
        recovery_bytes: 0,
        block_size: 0,
        is_sfx: false,
        is_encrypted,
        files,
        blocks: Vec::new(),
    })
}

fn extract_rar_pipeline(
    archive_path: &Path,
    dest: &Path,
    selected: Option<&BTreeSet<String>>,
    verify_only: bool,
    password: Option<&str>,
    telem: &Arc<PipelineTelemetry>,
    tx: &SyncSender<WorkerEvent>,
    t0: Instant,
) -> io::Result<()> {
    // List first to validate encryption/password handling, compute totals, and
    // mirror the selection logic used by the other backends.
    let manifest = read_rar_manifest(archive_path, password)?;
    let mut target_files = 0usize;
    let mut total_bytes = 0u64;
    for file in &manifest.files {
        if selection_allows(selected, &file.rel_path) {
            target_files += 1;
            total_bytes = total_bytes.saturating_add(file.uncompressed_size);
        }
    }
    telem.total_bytes.store(total_bytes, Ordering::Release);
    telem.total_files.store(target_files, Ordering::Release);

    if target_files == 0 {
        let elapsed = t0.elapsed().as_secs_f64().max(1e-6);
        let summary = format!(
            "Done (RAR) — {} 0 files in {:.2}s",
            if verify_only { "Verified" } else { "Extracted" },
            elapsed
        );
        let _ = tx.send(WorkerEvent::Log(summary.clone()));
        let _ = tx.send(WorkerEvent::OperationFinished {
            summary,
            elapsed_secs: elapsed,
        });
        return Ok(());
    }

    if !verify_only {
        fs::create_dir_all(dest)?;
    }
    let archive = rar_open(archive_path, password);
    let mut open = archive.open_for_processing().map_err(map_rar_error)?;
    let _ = tx.send(WorkerEvent::Phase(
        if verify_only {
            "Verifying RAR Archive".into()
        } else {
            "Extracting RAR Archive".into()
        },
        format!("Processing {} file(s)...", target_files),
    ));
    let mut processed_files = 0usize;
    let mut processed_bytes = 0u64;
    loop {
        if telem.cancelled.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Operation cancelled by user",
            ));
        }
        let Some(header) = open.read_header().map_err(map_rar_error)? else {
            break;
        };
        let entry = header.entry();
        let rel_path = entry.filename.to_string_lossy().replace('\\', "/");
        let is_directory = entry.is_directory();
        let entry_size = entry.unpacked_size;
        if is_directory || !selection_allows(selected, &rel_path) {
            open = header.skip().map_err(map_rar_error)?;
            continue;
        }
        let safe_rel = sanitize_archive_path(&rel_path)?;
        if verify_only {
            open = header.test().map_err(map_rar_error)?;
        } else {
            let out_path = dest.join(&safe_rel);
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            if out_path.exists() {
                match fs::remove_file(&out_path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
            }
            open = header.extract_to(&out_path).map_err(map_rar_error)?;
        }
        processed_files += 1;
        processed_bytes = processed_bytes.saturating_add(entry_size);
        telem.files_processed.store(processed_files, Ordering::Relaxed);
        telem.bytes_processed.store(processed_bytes, Ordering::Relaxed);
        telem.bytes_ingested.store(processed_bytes, Ordering::Relaxed);
    }

    let elapsed = t0.elapsed().as_secs_f64().max(1e-6);
    let summary = format!(
        "Done (RAR) — {} {} files ({}) in {:.2}s ({:.1} MB/s)",
        if verify_only { "Verified" } else { "Extracted" },
        processed_files,
        format_bytes(processed_bytes),
        elapsed,
        (processed_bytes as f64 / (1024.0 * 1024.0)) / elapsed
    );
    let _ = tx.send(WorkerEvent::Log(summary.clone()));
    let _ = tx.send(WorkerEvent::OperationFinished {
        summary,
        elapsed_secs: elapsed,
    });
    Ok(())
}

// ============================================================================
// 7D. POSIX TAR / TAR.GZ / TAR.XZ / TAR.ZST BACKEND
// ============================================================================

fn open_tar_reader(path: &Path, format: ArchiveFormat) -> io::Result<Box<dyn Read>> {
    let file = open_file_sequential(path)?;
    let buffered = BufReader::new(file);
    let reader: Box<dyn Read> = match format {
        ArchiveFormat::Tar => Box::new(buffered),
        ArchiveFormat::TarGz => Box::new(flate2::read::GzDecoder::new(buffered)),
        ArchiveFormat::TarXz => Box::new(xz2::read::XzDecoder::new(buffered)),
        ArchiveFormat::TarZst => Box::new(zstd::stream::Decoder::new(buffered)?),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "format is not a TAR archive",
            ))
        }
    };
    Ok(reader)
}

fn drain_reader_to_eof(reader: &mut dyn Read) -> io::Result<()> {
    let mut sink = [0u8; 64 * 1024];
    loop {
        let read = reader.read(&mut sink)?;
        if read == 0 {
            return Ok(());
        }
    }
}

fn transfer_tar_entry<R: Read>(
    reader: &mut R,
    writer: &mut dyn Write,
    telem: &Arc<PipelineTelemetry>,
    processed_bytes: &mut u64,
    track: bool,
) -> io::Result<()> {
    let mut buffer = [0u8; 64 * 1024];
    loop {
        if telem.cancelled.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Operation cancelled by user",
            ));
        }
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            return Ok(());
        }
        writer.write_all(&buffer[..read])?;
        if track {
            *processed_bytes = processed_bytes.saturating_add(read as u64);
            telem
                .bytes_processed
                .store(*processed_bytes, Ordering::Relaxed);
            telem
                .bytes_ingested
                .store(*processed_bytes, Ordering::Relaxed);
        }
    }
}

fn read_tar_manifest(target: &Path, format: ArchiveFormat) -> io::Result<ArchiveManifest> {
    if !target.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("TAR archive '{}' not found", target.display()),
        ));
    }
    let reader = open_tar_reader(target, format)?;
    let mut archive = tar::Archive::new(reader);
    let mut files = Vec::new();
    for entry in archive.entries()? {
        let entry = entry?;
        let header = entry.header();
        if !header.entry_type().is_file() {
            continue;
        }
        let size = header.size()?;
        let mtime_secs = header.mtime().unwrap_or(0);
        let mode_or_attrs = header.mode().unwrap_or(0);
        let rel_path = entry.path()?.to_string_lossy().replace('\\', "/");
        files.push(FileEntry {
            rel_path,
            uncompressed_size: size,
            solid_offset: files.len() as u64,
            blake3_hash: [0u8; 32],
            legacy_crc32: 0,
            mtime_secs,
            mode_or_attrs,
        });
    }
    let mut inner = archive.into_inner();
    drain_reader_to_eof(&mut inner)?;
    let total_archive_bytes = fs::metadata(target)?.len();
    Ok(ArchiveManifest {
        format,
        base_archive_path: target.to_path_buf(),
        volume_paths: vec![target.to_path_buf()],
        total_archive_bytes,
        recovery_bytes: 0,
        block_size: 0,
        is_sfx: false,
        is_encrypted: false,
        files,
        blocks: Vec::new(),
    })
}

fn extract_tar_pipeline(
    archive_path: &Path,
    dest: &Path,
    selected: Option<&BTreeSet<String>>,
    verify_only: bool,
    telem: &Arc<PipelineTelemetry>,
    tx: &SyncSender<WorkerEvent>,
    t0: Instant,
    format: ArchiveFormat,
) -> io::Result<()> {
    let manifest = read_tar_manifest(archive_path, format)?;
    let mut target_files = 0usize;
    let mut total_bytes = 0u64;
    for file in &manifest.files {
        if selection_allows(selected, &file.rel_path) {
            target_files += 1;
            total_bytes = total_bytes.saturating_add(file.uncompressed_size);
        }
    }
    telem.total_bytes.store(total_bytes, Ordering::Release);
    telem.total_files.store(target_files, Ordering::Release);
    if target_files == 0 {
        let elapsed = t0.elapsed().as_secs_f64().max(1e-6);
        let summary = format!(
            "Done (TAR) — {} 0 files in {:.2}s",
            if verify_only { "Verified" } else { "Extracted" },
            elapsed
        );
        let _ = tx.send(WorkerEvent::Log(summary.clone()));
        let _ = tx.send(WorkerEvent::OperationFinished {
            summary,
            elapsed_secs: elapsed,
        });
        return Ok(());
    }

    if !verify_only {
        fs::create_dir_all(dest)?;
    }
    let reader = open_tar_reader(archive_path, format)?;
    let mut archive = tar::Archive::new(reader);
    let _ = tx.send(WorkerEvent::Phase(
        if verify_only {
            "Verifying TAR Archive".into()
        } else {
            "Extracting TAR Archive".into()
        },
        format!("Processing {} file(s)...", target_files),
    ));
    let mut processed_files = 0usize;
    let mut processed_bytes = 0u64;
    let mut sink = io::sink();
    for entry in archive.entries()? {
        if telem.cancelled.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Operation cancelled by user",
            ));
        }
        let mut entry = entry?;
        let header = entry.header();
        let is_file = header.entry_type().is_file();
        let _entry_size = header.size()?;
        let mtime_secs = header.mtime().unwrap_or(0);
        let mode_or_attrs = header.mode().unwrap_or(0);
        let rel_path = entry.path()?.to_string_lossy().replace('\\', "/");
        if !is_file || !selection_allows(selected, &rel_path) {
            transfer_tar_entry(&mut entry, &mut sink, telem, &mut processed_bytes, false)?;
            continue;
        }
        let safe_rel = sanitize_archive_path(&rel_path)?;
        if verify_only {
            transfer_tar_entry(&mut entry, &mut sink, telem, &mut processed_bytes, true)?;
        } else {
            let out_path = dest.join(&safe_rel);
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out = BufWriter::with_capacity(1024 * 1024, File::create(&out_path)?);
            transfer_tar_entry(&mut entry, &mut out, telem, &mut processed_bytes, true)?;
            out.flush()?;
            drop(out);
            restore_file_metadata(&out_path, mtime_secs, mode_or_attrs);
        }
        processed_files += 1;
        telem
            .files_processed
            .store(processed_files, Ordering::Relaxed);
    }
    let mut inner = archive.into_inner();
    drain_reader_to_eof(&mut inner)?;

    let elapsed = t0.elapsed().as_secs_f64().max(1e-6);
    let summary = format!(
        "Done (TAR) — {} {} files ({}) in {:.2}s ({:.1} MB/s)",
        if verify_only { "Verified" } else { "Extracted" },
        processed_files,
        format_bytes(processed_bytes),
        elapsed,
        (processed_bytes as f64 / (1024.0 * 1024.0)) / elapsed
    );
    let _ = tx.send(WorkerEvent::Log(summary.clone()));
    let _ = tx.send(WorkerEvent::OperationFinished {
        summary,
        elapsed_secs: elapsed,
    });
    Ok(())
}

fn write_tar_archive<W: Write>(
    writer: W,
    staged_files: &[(PathBuf, String, u64)],
    telem: &Arc<PipelineTelemetry>,
    tx: &SyncSender<WorkerEvent>,
) -> io::Result<W> {
    let mut builder = tar::Builder::new(writer);
    builder.follow_symlinks(false);
    let mut processed_files = 0usize;
    let mut processed_bytes = 0u64;
    for (abs_path, rel_path, size) in staged_files {
        if telem.cancelled.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Operation cancelled by user",
            ));
        }
        let _ = tx.send(WorkerEvent::Phase(
            "TAR Packaging".into(),
            format!("Packing: {}", rel_path),
        ));
        builder
            .append_path_with_name(abs_path, Path::new(rel_path.as_str()))
            .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("TAR append error for '{}': {}", rel_path, e),
            )
        })?;
        processed_files += 1;
        processed_bytes = processed_bytes.saturating_add(*size);
        telem
            .files_processed
            .store(processed_files, Ordering::Relaxed);
        telem
            .bytes_processed
            .store(processed_bytes, Ordering::Relaxed);
        telem
            .bytes_ingested
            .store(processed_bytes, Ordering::Relaxed);
    }
    builder
        .into_inner()
        .map_err(|e| io::Error::new(e.kind(), format!("TAR finish error: {}", e)))
}

fn compress_tar_pipeline(
    staged_files: &[(PathBuf, String, u64)],
    out_archive: &Path,
    format: ArchiveFormat,
    preset: CompressionPreset,
    telem: &Arc<PipelineTelemetry>,
    tx: &SyncSender<WorkerEvent>,
    t0: Instant,
) -> io::Result<ArchiveManifest> {
    if let Some(parent) = out_archive.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let _ = tx.send(WorkerEvent::Phase(
        format!("TAR Packaging (.{})", format.extension()),
        format!("Packing {} files...", staged_files.len()),
    ));
    let file = File::create(out_archive)?;
    let buffered = BufWriter::with_capacity(1024 * 1024, file);
    let (gz_level, xz_level, zstd_level) = match preset {
        CompressionPreset::Store => (0u32, 0u32, 1i32),
        CompressionPreset::FastZstd => (1, 2, 3),
        CompressionPreset::BalancedZstd => (6, 6, 9),
        CompressionPreset::UltraHybridRace => (9, 9, 15),
    };
    match format {
        ArchiveFormat::Tar => {
            let mut inner = write_tar_archive(buffered, staged_files, telem, tx)?;
            inner.flush()?;
        }
        ArchiveFormat::TarGz => {
            let encoder =
                flate2::write::GzEncoder::new(buffered, flate2::Compression::new(gz_level));
            let encoder = write_tar_archive(encoder, staged_files, telem, tx)?;
            let mut inner = encoder.finish()?;
            inner.flush()?;
        }
        ArchiveFormat::TarXz => {
            let encoder = xz2::write::XzEncoder::new(buffered, xz_level);
            let encoder = write_tar_archive(encoder, staged_files, telem, tx)?;
            let mut inner = encoder.finish()?;
            inner.flush()?;
        }
        ArchiveFormat::TarZst => {
            let encoder = zstd::stream::Encoder::new(buffered, zstd_level)?;
            let encoder = write_tar_archive(encoder, staged_files, telem, tx)?;
            let mut inner = encoder.finish()?;
            inner.flush()?;
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "format is not a TAR archive",
            ))
        }
    }

    let final_size = fs::metadata(out_archive)?.len();
    telem.bytes_written.store(final_size, Ordering::Release);
    let total_in = telem.bytes_processed.load(Ordering::Acquire);
    let elapsed = t0.elapsed().as_secs_f64().max(1e-6);
    let mut files = Vec::with_capacity(staged_files.len());
    for (abs_path, rel_path, size) in staged_files {
        let metadata = fs::metadata(abs_path).ok();
        let mtime_secs = metadata
            .as_ref()
            .and_then(|md| md.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        files.push(FileEntry {
            rel_path: rel_path.clone(),
            uncompressed_size: *size,
            solid_offset: files.len() as u64,
            blake3_hash: [0u8; 32],
            legacy_crc32: 0,
            mtime_secs,
            mode_or_attrs: 0,
        });
    }
    let summary = format!(
        "Done (TAR) — Packed {} files ({} -> {} | {:.2}:1) in {:.2}s ({:.1} MB/s)",
        files.len(),
        format_bytes(total_in),
        format_bytes(final_size),
        total_in as f64 / final_size.max(1) as f64,
        elapsed,
        (total_in as f64 / (1024.0 * 1024.0)) / elapsed
    );
    let _ = tx.send(WorkerEvent::Log(summary.clone()));
    let _ = tx.send(WorkerEvent::OperationFinished {
        summary,
        elapsed_secs: elapsed,
    });
    Ok(ArchiveManifest {
        format,
        base_archive_path: out_archive.to_path_buf(),
        volume_paths: vec![out_archive.to_path_buf()],
        total_archive_bytes: final_size,
        recovery_bytes: 0,
        block_size: 0,
        is_sfx: false,
        is_encrypted: false,
        files,
        blocks: Vec::new(),
    })
}

// ============================================================================
// 8. MULTI-READER SOLID COMPRESSION (64K DICT CARRY) & PARALLEL EXTRACTION
// ============================================================================

pub struct PipelineTelemetry {
    pub cancelled: AtomicBool,
    pub total_bytes: AtomicU64,
    pub bytes_ingested: AtomicU64,
    pub bytes_processed: AtomicU64,
    pub bytes_written: AtomicU64,
    pub total_files: AtomicUsize,
    pub files_processed: AtomicUsize,
    pub total_blocks: AtomicUsize,
    pub blocks_completed: AtomicUsize,
}

impl PipelineTelemetry {
    pub fn new() -> Self {
        Self {
            cancelled: AtomicBool::new(false),
            total_bytes: AtomicU64::new(0),
            bytes_ingested: AtomicU64::new(0),
            bytes_processed: AtomicU64::new(0),
            bytes_written: AtomicU64::new(0),
            total_files: AtomicUsize::new(0),
            files_processed: AtomicUsize::new(0),
            total_blocks: AtomicUsize::new(0),
            blocks_completed: AtomicUsize::new(0),
        }
    }
}

pub enum WorkerEvent {
    Phase(String, String),
    Log(String),
    ArchiveReady(ArchiveManifest),
    OperationFinished { summary: String, elapsed_secs: f64 },
    Error(String),
}

struct IngestedFileChunk {
    rel_path: String,
    uncompressed_size: u64,
    blake3_hash: [u8; 32],
    data: Vec<u8>,
    mtime_secs: u64,
    mode_or_attrs: u32,
}

struct BlockWorkItem {
    blk_idx: usize,
    raw_blk: Vec<u8>,
    prev_tail_dict: Option<Vec<u8>>,
}

fn read_file_for_solid_stream(abs_p: &Path, rel_p: &str) -> io::Result<IngestedFileChunk> {
    let mut f = open_file_sequential(abs_p)?;
    let md = f.metadata()?;
    let actual_sz = md.len();
    let mtime_secs = md.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    #[cfg(unix)]
    let mode_or_attrs = {
        use std::os::unix::fs::MetadataExt;
        md.mode()
    };
    #[cfg(windows)]
    let mode_or_attrs = {
        use std::os::windows::fs::MetadataExt;
        md.file_attributes()
    };
    #[cfg(not(any(unix, windows)))]
    let mode_or_attrs = 0u32;

    if actual_sz == 0 {
        return Ok(IngestedFileChunk {
            rel_path: rel_p.to_string(),
            uncompressed_size: 0,
            blake3_hash: blake3_hash(&[]),
            data: Vec::new(),
            mtime_secs,
            mode_or_attrs,
        });
    }
    if actual_sz < MMAP_THRESHOLD_BYTES {
        let mut buf = vec![0u8; actual_sz as usize];
        f.read_exact(&mut buf)?;
        let hash = blake3_hash(&buf);
        Ok(IngestedFileChunk {
            rel_path: rel_p.to_string(),
            uncompressed_size: actual_sz,
            blake3_hash: hash,
            data: buf,
            mtime_secs,
            mode_or_attrs,
        })
    } else {
        let mmap = ReadOnlyMmap::from_file(&f, actual_sz as usize)?;
        let sl = mmap.as_slice();
        let hash = blake3_hash(sl);
        Ok(IngestedFileChunk {
            rel_path: rel_p.to_string(),
            uncompressed_size: actual_sz,
            blake3_hash: hash,
            data: sl.to_vec(),
            mtime_secs,
            mode_or_attrs,
        })
    }
}

fn write_paced_slice<W: Write>(writer: &mut W, mut data: &[u8], chunk_size: usize) -> io::Result<()> {
    let step = chunk_size.max(65536);
    while !data.is_empty() {
        let take = step.min(data.len());
        writer.write_all(&data[..take])?;
        data = &data[take..];
    }
    Ok(())
}

pub fn compress_archive_pipeline(
    inputs: &[PathBuf],
    out_archive: &Path,
    format: ArchiveFormat,
    preset: CompressionPreset,
    split: VolumeSplitOption,
    recovery: RecoveryRedundancy,
    password: Option<&str>,
    telem: &Arc<PipelineTelemetry>,
    tx: &SyncSender<WorkerEvent>,
) -> io::Result<ArchiveManifest> {
    if format == ArchiveFormat::Rar {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "RAR creation is not supported — .rar archives are list/test/extract only. Choose .oxz, .zip, or .7z.",
        ));
    }
    let t0 = Instant::now();
    let cpu_cores = thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
    let src_probe = inputs.first().map(|p| p.as_path()).unwrap_or(out_archive);
    let src_profile = probe_storage_topology(src_probe, cpu_cores);
    let dst_profile = probe_storage_topology(out_archive, cpu_cores);
    let _ = tx.send(WorkerEvent::Log(format!("[Source Bus] {}", src_profile.topology_tag)));
    let _ = tx.send(WorkerEvent::Log(format!("[Target Bus] {}", dst_profile.topology_tag)));
    let _ = tx.send(WorkerEvent::Phase(
        "Stage 1/4: Scanning Directory Tree".into(),
        "Enumerating source files and computing solid dictionary sort order...".into(),
    ));
    let mut staged_files: Vec<(PathBuf, String, u64)> = Vec::new();
    let mut total_bytes = 0u64;
    let mut skipped_count = 0usize;
    let mut last_scan_emit = Instant::now();
    for root in inputs {
        if telem.cancelled.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "Operation cancelled by user"));
        }
        let root_meta = match fs::symlink_metadata(root) {
            Ok(m) => m,
            Err(e) => {
                skipped_count += 1;
                let _ = tx.send(WorkerEvent::Log(format!("[Warning] Skipped inaccessible root '{}': {}", root.display(), e)));
                continue;
            }
        };
        if root_meta.file_type().is_symlink() {
            continue;
        }
        if root_meta.is_file() {
            let sz = root_meta.len();
            total_bytes += sz;
            let leaf = root
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "file".to_string());
            staged_files.push((root.clone(), leaf, sz));
            telem.total_files.store(staged_files.len(), Ordering::Relaxed);
            telem.total_bytes.store(total_bytes, Ordering::Relaxed);
        } else if root_meta.is_dir() {
            let base_prefix = root.parent().unwrap_or(root);
            let mut stack = vec![root.clone()];
            while let Some(dir) = stack.pop() {
                if telem.cancelled.load(Ordering::Relaxed) {
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "Operation cancelled by user"));
                }
                let entries = match fs::read_dir(&dir) {
                    Ok(rd) => rd,
                    Err(e) => {
                        skipped_count += 1;
                        let _ = tx.send(WorkerEvent::Log(format!("[Warning] Unreadable directory '{}': {}", dir.display(), e)));
                        continue;
                    }
                };
                for entry_res in entries {
                    let entry = match entry_res {
                        Ok(e) => e,
                        Err(_) => {
                            skipped_count += 1;
                            continue;
                        }
                    };
                    let ft = match entry.file_type() {
                        Ok(t) => t,
                        Err(_) => {
                            skipped_count += 1;
                            continue;
                        }
                    };
                    if ft.is_symlink() {
                        continue;
                    }
                    let p = entry.path();
                    if ft.is_dir() {
                        stack.push(p);
                    } else if ft.is_file() {
                        if let Ok(md) = entry.metadata() {
                            let sz = md.len();
                            let rel = p.strip_prefix(base_prefix).unwrap_or(&p).to_string_lossy().replace('\\', "/");
                            total_bytes += sz;
                            staged_files.push((p, rel, sz));
                            if staged_files.len() & 63 == 0 {
                                telem.total_files.store(staged_files.len(), Ordering::Relaxed);
                                telem.total_bytes.store(total_bytes, Ordering::Relaxed);
                                if last_scan_emit.elapsed() >= Duration::from_millis(80) {
                                    last_scan_emit = Instant::now();
                                    let _ = tx.send(WorkerEvent::Phase(
                                        "Stage 1/4: Scanning Directory Tree".into(),
                                        format!("Discovered {} files ({})...", staged_files.len(), format_bytes(total_bytes)),
                                    ));
                                }
                            }
                        } else {
                            skipped_count += 1;
                        }
                    }
                }
            }
        }
    }
    // Multiple roots can map to the same archive path (for example, two
    // different directories both named "src"). Deduplicate identical inputs
    // and reject genuine path collisions instead of silently overwriting.
    let mut seen_archive_paths: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut unique_files = Vec::with_capacity(staged_files.len());
    for (abs_p, rel_p, sz) in std::mem::take(&mut staged_files) {
        if let Some(previous_abs) = seen_archive_paths.get(&rel_p) {
            if previous_abs != &abs_p {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "Duplicate archive path '{}' produced by '{}' and '{}' — rename or split the inputs",
                        rel_p,
                        previous_abs.display(),
                        abs_p.display()
                    ),
                ));
            }
            continue;
        }
        seen_archive_paths.insert(rel_p.clone(), abs_p.clone());
        unique_files.push((abs_p, rel_p, sz));
    }
    staged_files = unique_files;
    total_bytes = staged_files.iter().map(|(_, _, sz)| *sz).sum();
    telem.total_files.store(staged_files.len(), Ordering::Release);
    telem.total_bytes.store(total_bytes, Ordering::Release);
    if staged_files.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "No readable files staged for compression"));
    }
    staged_files.sort_by(|a, b| {
        let path_a = Path::new(&a.1);
        let path_b = Path::new(&b.1);
        let ext_a = path_a.extension().and_then(|s| s.to_str()).unwrap_or("");
        let ext_b = path_b.extension().and_then(|s| s.to_str()).unwrap_or("");
        let dir_a = path_a.parent().and_then(|s| s.to_str()).unwrap_or("");
        let dir_b = path_b.parent().and_then(|s| s.to_str()).unwrap_or("");
        // Cluster by file extension, directory hierarchy, 64 KiB size bucket, then path
        ext_a.cmp(ext_b)
            .then_with(|| dir_a.cmp(dir_b))
            .then_with(|| (a.2 / 65536).cmp(&(b.2 / 65536)))
            .then_with(|| a.1.cmp(&b.1))
    });
    if format == ArchiveFormat::Zip {
        return compress_zip_pipeline(
            &staged_files,
            out_archive,
            preset,
            password,
            &dst_profile,
            telem,
            tx,
            t0,
        );
    }
    if format == ArchiveFormat::SevenZ {
        return compress_7z_pipeline(&staged_files, out_archive, password, telem, tx, t0);
    }
    if format.is_tar() {
        return compress_tar_pipeline(
            &staged_files,
            out_archive,
            format,
            preset,
            telem,
            tx,
            t0,
        );
    }
    let block_size = preset.block_size();
    let est_blocks = ((total_bytes as usize + block_size - 1) / block_size).max(1);
    telem.total_blocks.store(est_blocks, Ordering::Release);
    let workers = dst_profile.recommended_threads.max(1);
    let readers = src_profile.reader_threads.min(staged_files.len()).max(1);
    let _ = tx.send(WorkerEvent::Log(format!(
        "[Pipeline .oxz] {} reader(s) -> {} MiB solid packer (64K dict + Zstd/LZMA2 + BLAKE3) -> {} worker(s)...",
        readers,
        block_size / (1024 * 1024),
        workers,
    )));
    let _ = tx.send(WorkerEvent::Phase(
        "Stage 2/4: Parallel I/O & Multi-Core Compression".into(),
        format!("Streaming across {} reader(s) and {} compression core(s)...", readers, workers),
    ));
    let (block_tx, block_rx) = sync_channel::<BlockWorkItem>(workers * 2);
    let block_rx = Arc::new(Mutex::new(block_rx));
    let compressed_map = Arc::new(Mutex::new(BTreeMap::<usize, CompressedBlockPayload>::new()));
    let mut file_entries = Vec::with_capacity(staged_files.len());
    let mut actual_num_blocks = 0usize;
    let skipped_atomic = AtomicUsize::new(skipped_count);
    let next_file_idx = AtomicUsize::new(0);
    let expected_f_atomic = AtomicUsize::new(0);

    thread::scope(|s| -> io::Result<()> {
        let mut worker_handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let rx_clone = Arc::clone(&block_rx);
            let out_map = Arc::clone(&compressed_map);
            let telem_w = Arc::clone(telem);
            worker_handles.push(s.spawn(move || -> io::Result<()> {
                let mut arena = WorkerArena::new(block_size)?;
                loop {
                    if telem_w.cancelled.load(Ordering::Relaxed) {
                        break;
                    }
                    let item = {
                        let guard = rx_clone.lock().unwrap_or_else(|e| e.into_inner());
                        guard.recv()
                    };
                    match item {
                        Ok(work) => {
                            if telem_w.cancelled.load(Ordering::Relaxed) {
                                break;
                            }
                            let blk_len = work.raw_blk.len() as u64;
                            let payload = compress_block_race(
                                &work.raw_blk,
                                work.prev_tail_dict.as_deref(),
                                preset,
                                &mut arena,
                                &telem_w.cancelled,
                            );
                            if telem_w.cancelled.load(Ordering::Relaxed) {
                                break;
                            }
                            telem_w.bytes_written.fetch_add(payload.data.len() as u64, Ordering::Relaxed);
                            telem_w.bytes_processed.fetch_add(blk_len, Ordering::Relaxed);
                            telem_w.blocks_completed.fetch_add(1, Ordering::Relaxed);
                            out_map
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .insert(work.blk_idx, payload);
                        }
                        Err(_) => break,
                    }
                }
                Ok(())
            }));
        }
        let ready_files = Arc::new(Mutex::new(BTreeMap::<usize, Option<IngestedFileChunk>>::new()));
        let (file_notify_tx, file_notify_rx) = sync_channel::<()>(readers * 16);
        let mut reader_handles = Vec::with_capacity(readers);
        for _ in 0..readers {
            let files_ref = &staged_files;
            let next_idx_ref = &next_file_idx;
            let exp_idx_ref = &expected_f_atomic;
            let skip_ref = &skipped_atomic;
            let telem_r = Arc::clone(telem);
            let ready_ref = Arc::clone(&ready_files);
            let notify_tx = file_notify_tx.clone();
            reader_handles.push(s.spawn(move || {
                loop {
                    if telem_r.cancelled.load(Ordering::Relaxed) {
                        break;
                    }
                    let cur_expected = exp_idx_ref.load(Ordering::Acquire);
                    let peek_next = next_idx_ref.load(Ordering::Acquire);
                    if peek_next.saturating_sub(cur_expected) > readers * 32 {
                        thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    let f_idx = next_idx_ref.fetch_add(1, Ordering::AcqRel);
                    if f_idx >= files_ref.len() {
                        break;
                    }
                    let (ref abs_p, ref rel_p, est_sz) = files_ref[f_idx];
                    match read_file_for_solid_stream(abs_p, rel_p) {
                        Ok(chunk) => {
                            if chunk.uncompressed_size != est_sz {
                                let diff = chunk.uncompressed_size as i64 - est_sz as i64;
                                if diff > 0 {
                                    telem_r.total_bytes.fetch_add(diff as u64, Ordering::Relaxed);
                                } else {
                                    telem_r.total_bytes.fetch_sub((-diff) as u64, Ordering::Relaxed);
                                }
                            }
                            telem_r.bytes_ingested.fetch_add(chunk.uncompressed_size, Ordering::Relaxed);
                            ready_ref
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .insert(f_idx, Some(chunk));
                        }
                        Err(_) => {
                            skip_ref.fetch_add(1, Ordering::Relaxed);
                            telem_r.total_bytes.fetch_sub(est_sz, Ordering::Relaxed);
                            ready_ref
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .insert(f_idx, None);
                        }
                    }
                    let _ = notify_tx.try_send(());
                }
            }));
        }
        drop(file_notify_tx);
        let send_block_cancellable = |mut work_opt: Option<BlockWorkItem>| -> io::Result<()> {
            while let Some(w) = work_opt.take() {
                if telem.cancelled.load(Ordering::Relaxed) {
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "Operation cancelled by user"));
                }
                match block_tx.try_send(w) {
                    Ok(()) => return Ok(()),
                    Err(TrySendError::Full(returned)) => {
                        work_opt = Some(returned);
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(TrySendError::Disconnected(_)) => {
                        return Err(io::Error::new(io::ErrorKind::Interrupted, "Operation cancelled by user"));
                    }
                }
            }
            Ok(())
        };
        let mut current_block = Vec::with_capacity(block_size);
        let mut rolling_tail_dict: Option<Vec<u8>> = None;
        let mut solid_offset = 0u64;
        let mut blk_seq = 0usize;
        let mut expected_f_idx = 0usize;
        let total_staged_len = staged_files.len();
        let mut last_activity_emit = Instant::now();
        while expected_f_idx < total_staged_len {
            if telem.cancelled.load(Ordering::Relaxed) {
                break;
            }
            let maybe_entry = {
                let mut guard = ready_files.lock().unwrap_or_else(|e| e.into_inner());
                guard.remove(&expected_f_idx)
            };
            let Some(chunk_opt) = maybe_entry else {
                let _ = file_notify_rx.recv_timeout(Duration::from_millis(5));
                continue;
            };
            expected_f_idx += 1;
            expected_f_atomic.store(expected_f_idx, Ordering::Release);
            telem.files_processed.store(expected_f_idx, Ordering::Relaxed);
            if let Some(chunk) = chunk_opt {
                if last_activity_emit.elapsed() >= Duration::from_millis(80)
                    && !telem.cancelled.load(Ordering::Relaxed)
                {
                    last_activity_emit = Instant::now();
                    let _ = tx.send(WorkerEvent::Phase(
                        "Stage 2/4: Parallel I/O & Multi-Core Compression".into(),
                        format!("Packing & hashing (BLAKE3): {}", chunk.rel_path),
                    ));
                }
                file_entries.push(FileEntry {
                    rel_path: chunk.rel_path,
                    uncompressed_size: chunk.uncompressed_size,
                    solid_offset,
                    blake3_hash: chunk.blake3_hash,
                    legacy_crc32: 0,
                    mtime_secs: chunk.mtime_secs,
                    mode_or_attrs: chunk.mode_or_attrs,
                });
                solid_offset += chunk.uncompressed_size;
                let mut sl = chunk.data.as_slice();
                while !sl.is_empty() {
                    if telem.cancelled.load(Ordering::Relaxed) {
                        break;
                    }
                    let space = block_size - current_block.len();
                    let take = space.min(sl.len());
                    current_block.extend_from_slice(&sl[..take]);
                    sl = &sl[take..];
                    if current_block.len() == block_size {
                        let ready_blk = std::mem::replace(&mut current_block, Vec::with_capacity(block_size));
                        let next_dict = if ready_blk.len() >= DICT_CARRY_BYTES {
                            Some(ready_blk[ready_blk.len() - DICT_CARRY_BYTES..].to_vec())
                        } else {
                            Some(ready_blk.clone())
                        };
                        let work = BlockWorkItem {
                            blk_idx: blk_seq,
                            raw_blk: ready_blk,
                            prev_tail_dict: rolling_tail_dict,
                        };
                        rolling_tail_dict = next_dict;
                        if let Err(e) = send_block_cancellable(Some(work)) {
                            drop(block_tx);
                            for rh in reader_handles { let _ = rh.join(); }
                            for wh in worker_handles { let _ = wh.join(); }
                            return Err(e);
                        }
                        blk_seq += 1;
                    }
                }
            }
        }
        if telem.cancelled.load(Ordering::Relaxed) {
            drop(block_tx);
            for rh in reader_handles { let _ = rh.join(); }
            for wh in worker_handles { let _ = wh.join(); }
            return Err(io::Error::new(io::ErrorKind::Interrupted, "Operation cancelled by user"));
        }
        for rh in reader_handles {
            let _ = rh.join();
        }
        if !current_block.is_empty() || blk_seq == 0 {
            let work = BlockWorkItem {
                blk_idx: blk_seq,
                raw_blk: current_block,
                prev_tail_dict: rolling_tail_dict,
            };
            if let Err(e) = send_block_cancellable(Some(work)) {
                drop(block_tx);
                for wh in worker_handles { let _ = wh.join(); }
                return Err(e);
            }
            blk_seq += 1;
        }
        actual_num_blocks = blk_seq;
        telem.total_blocks.store(actual_num_blocks, Ordering::Release);
        drop(block_tx);
        for h in worker_handles {
            h.join().map_err(|_| io::Error::new(io::ErrorKind::Other, "Worker thread panicked"))??;
        }
        Ok(())
    })?;
    skipped_count = skipped_atomic.load(Ordering::Acquire);
    if telem.cancelled.load(Ordering::Relaxed) {
        return Err(io::Error::new(io::ErrorKind::Interrupted, "Operation cancelled by user"));
    }
    let _ = tx.send(WorkerEvent::Phase(
        "Stage 3/4: Serializing Solid OXZ Container & BLAKE3 Manifest".into(),
        format!("Packing {} verified super-blocks & BLAKE3 directory...", actual_num_blocks),
    ));
    let mut protected_buf = Vec::new();
    protected_buf.extend_from_slice(MAGIC_HEADER);
    protected_buf.extend_from_slice(&(block_size as u32).to_le_bytes());
    protected_buf.extend_from_slice(&(actual_num_blocks as u32).to_le_bytes());
    let mut cur_off = 16u64;
    let mut block_descs = Vec::with_capacity(actual_num_blocks);
    let mut map_guard = compressed_map.lock().unwrap_or_else(|e| e.into_inner());
    for idx in 0..actual_num_blocks {
        let payload = map_guard
            .remove(&idx)
            .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "Missing compressed block"))?;
        let c_len = payload.data.len() as u32;
        protected_buf.extend_from_slice(&payload.data);
        block_descs.push(BlockDescriptor {
            filter: payload.filter,
            has_dict_carry: payload.has_dict_carry,
            codec: payload.codec,
            uncompressed_size: payload.uncompressed_size,
            compressed_size: c_len,
            solid_stream_offset: cur_off,
            blake3_hash: payload.blake3_hash,
        });
        cur_off += c_len as u64;
    }
    drop(map_guard);
    let man_off = cur_off;
    let mut man_buf = Vec::new();
    man_buf.extend_from_slice(&(file_entries.len() as u32).to_le_bytes());
    for fe in &file_entries {
        let p_bytes = fe.rel_path.as_bytes();
        let p_len_u16 = u16::try_from(p_bytes.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Archive path exceeds 65535 bytes"))?;
        man_buf.extend_from_slice(&p_len_u16.to_le_bytes());
        man_buf.extend_from_slice(p_bytes);
        man_buf.extend_from_slice(&fe.uncompressed_size.to_le_bytes());
        man_buf.extend_from_slice(&fe.solid_offset.to_le_bytes());
        man_buf.extend_from_slice(&fe.blake3_hash);
        man_buf.extend_from_slice(&fe.mtime_secs.to_le_bytes());
        man_buf.extend_from_slice(&fe.mode_or_attrs.to_le_bytes());
    }
    for bd in &block_descs {
        man_buf.push(bd.filter.to_wire(bd.has_dict_carry));
        man_buf.push(bd.codec as u8);
        man_buf.extend_from_slice(&bd.uncompressed_size.to_le_bytes());
        man_buf.extend_from_slice(&bd.compressed_size.to_le_bytes());
        man_buf.extend_from_slice(&bd.solid_stream_offset.to_le_bytes());
        man_buf.extend_from_slice(&bd.blake3_hash);
    }
    let man_hash = blake3_hash(&man_buf);
    protected_buf.extend_from_slice(&man_buf);
    protected_buf.extend_from_slice(&man_off.to_le_bytes());
    protected_buf.extend_from_slice(&(man_buf.len() as u32).to_le_bytes());
    protected_buf.extend_from_slice(&man_hash);
    protected_buf.extend_from_slice(FOOTER_MAGIC);
    let mut is_encrypted = false;
    if let Some(pass) = password {
        if !pass.is_empty() {
            is_encrypted = true;
            let _ = tx.send(WorkerEvent::Phase(
                "Stage 3/4: ChaCha20-BLAKE3 AEAD Encryption".into(),
                "Deriving keyed BLAKE3 KDF (60,000 rounds) & encrypting payload...".into(),
            ));
            let mut salt = [0u8; 16];
            let mut nonce = [0u8; 12];
            get_os_random_bytes(&mut salt)?;
            get_os_random_bytes(&mut nonce)?;
            let key = derive_key_blake3(pass.as_bytes(), &salt, 60_000);
            chacha20_xor(&key, &nonce, 1, &mut protected_buf[16..]);
            let mac = *blake3::keyed_hash(&key, &protected_buf).as_bytes();
            let mut enc_wrapped = Vec::with_capacity(protected_buf.len() + 68);
            enc_wrapped.extend_from_slice(ENCRYPTED_MAGIC);
            enc_wrapped.extend_from_slice(&salt);
            enc_wrapped.extend_from_slice(&nonce);
            enc_wrapped.extend_from_slice(&mac);
            enc_wrapped.extend_from_slice(&protected_buf);
            protected_buf = enc_wrapped;
        }
    }
    if telem.cancelled.load(Ordering::Relaxed) {
        return Err(io::Error::new(io::ErrorKind::Interrupted, "Operation cancelled by user"));
    }
    let _ = tx.send(WorkerEvent::Phase(
        "Stage 4/4: Parallel Reed-Solomon FEC & Aligned Output".into(),
        format!("Computing {} parity shards across {} threads and writing sector-aligned output...", recovery.label(), workers),
    ));
    let recovery_record = build_recovery_record(&protected_buf, recovery, workers, &telem.cancelled)?;
    let recovery_bytes = recovery_record.len() as u64;
    let mut final_paths = Vec::new();
    let final_size: u64;
    if split.is_sfx() {
        let stub_bytes = read_clean_sfx_stub_binary()?;
        let sfx_out = resolve_sfx_output_path(out_archive);
        if let Some(parent) = sfx_out.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let payload_total = (protected_buf.len() + recovery_record.len()) as u64;
        let single_exe_total = (stub_bytes.len() as u64) + payload_total + 24;
        if single_exe_total <= SFX_MAX_EMBEDDED_BYTES {
            let start_pos = stub_bytes.len() as u64;
            let end_pos = start_pos + payload_total;
            let mut trailer = [0u8; 24];
            trailer[0..8].copy_from_slice(&start_pos.to_le_bytes());
            trailer[8..16].copy_from_slice(&end_pos.to_le_bytes());
            trailer[16..24].copy_from_slice(SFX_TRAILER_MAGIC);
            let mut sg_writer = DirectSectorGatherWriter::create(&sfx_out, &dst_profile, single_exe_total)?;
            sg_writer.write_vectored_slices(&[&stub_bytes, &protected_buf, &recovery_record, &trailer])?;
            final_size = sg_writer.finish()?;
            final_paths.push(sfx_out);
        } else {
            let mut stub_writer = DirectSectorGatherWriter::create(&sfx_out, &dst_profile, stub_bytes.len() as u64)?;
            stub_writer.write_vectored_slices(&[&stub_bytes])?;
            let stub_written = stub_writer.finish()?;
            final_paths.push(sfx_out.clone());
            let stem = sfx_out
                .with_extension("oxz")
                .to_string_lossy()
                .to_string();
            let total_combined = protected_buf.len() + recovery_record.len();
            let mut global_off = 0usize;
            let mut part = 1u32;
            while global_off < total_combined {
                let take = SFX_PART_SPLIT_BYTES.min(total_combined - global_off);
                let vol_path = PathBuf::from(format!("{}.{:03}", stem, part));
                let mut vol_writer = DirectSectorGatherWriter::create(&vol_path, &dst_profile, take as u64)?;
                let mut rem = take;
                let mut cur = global_off;
                while rem > 0 {
                    if cur < protected_buf.len() {
                        let n = rem.min(protected_buf.len() - cur);
                        vol_writer.write_vectored_slices(&[&protected_buf[cur..cur + n]])?;
                        cur += n;
                        rem -= n;
                    } else {
                        let r_off = cur - protected_buf.len();
                        let n = rem.min(recovery_record.len() - r_off);
                        vol_writer.write_vectored_slices(&[&recovery_record[r_off..r_off + n]])?;
                        cur += n;
                        rem -= n;
                    }
                }
                vol_writer.finish()?;
                final_paths.push(vol_path);
                global_off += take;
                part += 1;
            }
            final_size = stub_written + (total_combined as u64);
            let _ = tx.send(WorkerEvent::Log(format!(
                "[SFX Multi-Volume] Archive exceeds Windows 4 GiB PE limit — emitted {} launcher + {} companion volume(s).",
                sfx_out.file_name().and_then(|s| s.to_str()).unwrap_or("SFX.exe"),
                part - 1
            )));
        }
    } else if let Some(max_vol) = split.max_bytes() {
        let total_combined = protected_buf.len() + recovery_record.len();
        final_size = total_combined as u64;
        let stem = normalize_split_stem(out_archive);
        let max_v = max_vol as usize;
        let mut global_off = 0usize;
        let mut part = 1u32;
        while global_off < total_combined || part == 1 {
            let take = max_v.min(total_combined - global_off);
            let vol_path = PathBuf::from(format!("{}.{:03}", stem, part));
            if let Some(parent) = vol_path.parent() { if !parent.as_os_str().is_empty() { fs::create_dir_all(parent)?; } }
            let mut sg_writer = DirectSectorGatherWriter::create(&vol_path, &dst_profile, take as u64)?;
            let mut rem = take;
            let mut cur = global_off;
            while rem > 0 {
                if cur < protected_buf.len() {
                    let n = rem.min(protected_buf.len() - cur);
                    sg_writer.write_vectored_slices(&[&protected_buf[cur..cur + n]])?;
                    cur += n;
                    rem -= n;
                } else {
                    let r_off = cur - protected_buf.len();
                    let n = rem.min(recovery_record.len() - r_off);
                    sg_writer.write_vectored_slices(&[&recovery_record[r_off..r_off + n]])?;
                    cur += n;
                    rem -= n;
                }
            }
            sg_writer.finish()?;
            final_paths.push(vol_path);
            global_off += take;
            part += 1;
            if global_off >= total_combined { break; }
        }
    } else {
        if let Some(parent) = out_archive.parent() { if !parent.as_os_str().is_empty() { fs::create_dir_all(parent)?; } }
        let expected_len = (protected_buf.len() + recovery_record.len()) as u64;
        let mut sg_writer = DirectSectorGatherWriter::create(out_archive, &dst_profile, expected_len)?;
        sg_writer.write_vectored_slices(&[&protected_buf, &recovery_record])?;
        final_size = sg_writer.finish()?;
        final_paths.push(out_archive.to_path_buf());
    }
    let final_total_bytes = telem.total_bytes.load(Ordering::Acquire);
    let elapsed = t0.elapsed().as_secs_f64().max(1e-6);
    let ratio = final_total_bytes as f64 / final_size.max(1) as f64;
    let skip_note = if skipped_count > 0 {
        format!(" ({} skipped)", skipped_count)
    } else {
        String::new()
    };
    let summary = format!(
        "Done (OXZ) — Packed {} files{} ({} -> {} | {:.2}:1) in {:.2}s ({:.1} MB/s)",
        file_entries.len(),
        skip_note,
        format_bytes(final_total_bytes),
        format_bytes(final_size),
        ratio,
        elapsed,
        (final_total_bytes as f64 / (1024.0 * 1024.0)) / elapsed
    );
    let _ = tx.send(WorkerEvent::Log(summary.clone()));
    let _ = tx.send(WorkerEvent::OperationFinished {
        summary,
        elapsed_secs: elapsed,
    });
    let mount_target = if split.is_sfx() && final_paths.len() > 1 {
        final_paths[1].clone()
    } else {
        final_paths[0].clone()
    };
    Ok(ArchiveManifest {
        format: ArchiveFormat::Oxz,
        base_archive_path: mount_target,
        volume_paths: final_paths,
        total_archive_bytes: final_size,
        recovery_bytes,
        block_size,
        is_sfx: split.is_sfx(),
        is_encrypted,
        files: file_entries,
        blocks: block_descs,
    })
}

#[inline]
fn selection_allows(selected: Option<&BTreeSet<String>>, rel_path: &str) -> bool {
    match selected {
        None => true,
        Some(set) => set.contains(rel_path),
    }
}

/// Sets the decode-worker abort flag when the consuming thread leaves the scope,
/// including on early error returns, so scoped workers blocked on the decoded-block
/// backpressure queue always terminate instead of deadlocking the scope join.
struct ScopeAbortGuard(Arc<AtomicBool>);

impl Drop for ScopeAbortGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

// Differentiate between blocks decoded for dict carry vs. blocks containing target file bytes to prevent deadlock in decoded_blocks
pub fn extract_archive_pipeline(
    archive: &Path,
    dest: &Path,
    selected: Option<&BTreeSet<String>>,
    verify_only: bool,
    password: Option<&str>,
    telem: &Arc<PipelineTelemetry>,
    tx: &SyncSender<WorkerEvent>,
) -> io::Result<()> {
    let t0 = Instant::now();
    let cpu_cores = thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
    let dst_profile = probe_storage_topology(dest, cpu_cores);
    match ArchiveFormat::detect_from_path(archive) {
        ArchiveFormat::Zip => {
            return extract_zip_pipeline(archive, dest, selected, verify_only, password, &dst_profile, telem, tx, t0);
        }
        ArchiveFormat::SevenZ => {
            return extract_7z_pipeline(archive, dest, selected, verify_only, password, telem, tx, t0);
        }
        ArchiveFormat::Rar => {
            return extract_rar_pipeline(archive, dest, selected, verify_only, password, telem, tx, t0);
        }
        ArchiveFormat::Tar | ArchiveFormat::TarGz | ArchiveFormat::TarXz | ArchiveFormat::TarZst => {
            let format = ArchiveFormat::detect_from_path(archive);
            return extract_tar_pipeline(
                archive,
                dest,
                selected,
                verify_only,
                telem,
                tx,
                t0,
                format,
            );
        }
        ArchiveFormat::Oxz => {}
    }
    let (backing, volume_paths, total_len, recovery_bytes, is_sfx, is_encrypted) =
        open_oxz_container_backing(archive, password)?;
    let manifest = parse_oxz_manifest_from_backing(&backing, volume_paths, total_len, recovery_bytes, is_sfx, is_encrypted)?;
    let mut target_bytes = 0u64;
    let mut target_files = 0usize;
    let mut needed_blocks = vec![false; manifest.blocks.len()];
    let mut file_needed_blocks = vec![false; manifest.blocks.len()];
    for f in &manifest.files {
        if !selection_allows(selected, &f.rel_path) { continue; }
        target_bytes += f.uncompressed_size;
        target_files += 1;
        if f.uncompressed_size > 0 {
            let s_blk = (f.solid_offset / manifest.block_size as u64) as usize;
            let e_blk = ((f.solid_offset + f.uncompressed_size - 1) / manifest.block_size as u64) as usize;
            for b in s_blk..=e_blk.min(manifest.blocks.len().saturating_sub(1)) {
                needed_blocks[b] = true;
                file_needed_blocks[b] = true;
            }
        }
    }
    for b in (1..manifest.blocks.len()).rev() {
        if needed_blocks[b] && manifest.blocks[b].has_dict_carry {
            needed_blocks[b - 1] = true;
        }
    }
    let mut decode_chains: Vec<Vec<usize>> = Vec::new();
    let mut idx = 0usize;
    while idx < manifest.blocks.len() {
        if !needed_blocks[idx] {
            idx += 1;
            continue;
        }
        let mut chain = vec![idx];
        let mut next = idx + 1;
        while next < manifest.blocks.len() && needed_blocks[next] && manifest.blocks[next].has_dict_carry {
            chain.push(next);
            next += 1;
        }
        decode_chains.push(chain);
        idx = next;
    }
    let total_needed_blocks = needed_blocks.iter().filter(|&&b| b).count();
    telem.total_bytes.store(target_bytes, Ordering::Release);
    telem.total_files.store(target_files, Ordering::Release);
    telem.total_blocks.store(total_needed_blocks, Ordering::Release);
    let dec_workers = cpu_cores.min(decode_chains.len().max(1));
    let _ = tx.send(WorkerEvent::Phase(
        if verify_only { "Parallel Solid Verification (BLAKE3)".into() } else { "Multi-Core Streaming Extraction".into() },
        format!("Decoding {} super-blocks ({} chains) across {} workers -> {}...", total_needed_blocks, decode_chains.len(), dec_workers, dst_profile.topology_tag),
    ));
    let next_chain_pos = AtomicUsize::new(0);
    let abort_decode = Arc::new(AtomicBool::new(false));
    let decoded_blocks = Arc::new(Mutex::new(BTreeMap::<usize, io::Result<Vec<u8>>>::new()));
    let (blk_ready_tx, blk_ready_rx) = sync_channel::<()>(dec_workers * 4);
    let backing_ref = &backing;
    let manifest_ref = &manifest;
    let file_needed_ref = Arc::new(file_needed_blocks);
    let mut extracted_count = 0usize;

    thread::scope(|s| -> io::Result<()> {
        let _abort_guard = ScopeAbortGuard(Arc::clone(&abort_decode));
        let mut dec_handles = Vec::with_capacity(dec_workers);
        for _ in 0..dec_workers {
            let pos_ref = &next_chain_pos;
            let chains_ref = &decode_chains;
            let dec_map = Arc::clone(&decoded_blocks);
            let telem_d = Arc::clone(telem);
            let notify = blk_ready_tx.clone();
            let is_file_needed = Arc::clone(&file_needed_ref);
            let abort_workers = Arc::clone(&abort_decode);
            dec_handles.push(s.spawn(move || {
                let mut comp_scratch = Vec::new();
                loop {
                    if telem_d.cancelled.load(Ordering::Relaxed)
                        || abort_workers.load(Ordering::Relaxed)
                    {
                        break;
                    }
                    while dec_map.lock().unwrap_or_else(|e| e.into_inner()).len() >= dec_workers * 2 {
                        if telem_d.cancelled.load(Ordering::Relaxed)
                            || abort_workers.load(Ordering::Relaxed)
                        {
                            return;
                        }
                        thread::sleep(Duration::from_millis(2));
                    }
                    let c_pos = pos_ref.fetch_add(1, Ordering::Relaxed);
                    if c_pos >= chains_ref.len() {
                        break;
                    }
                    let mut chain_prev_tail: Option<Vec<u8>> = None;
                    for &b_idx in &chains_ref[c_pos] {
                        if telem_d.cancelled.load(Ordering::Relaxed)
                            || abort_workers.load(Ordering::Relaxed)
                        {
                            return;
                        }
                        let desc = &manifest_ref.blocks[b_idx];
                        let dict_arg = if desc.has_dict_carry { chain_prev_tail.as_deref() } else { None };
                        let res = backing_ref
                            .read_slice_into(desc.solid_stream_offset, desc.compressed_size as usize, &mut comp_scratch)
                            .and_then(|_| {
                                let mut out = vec![0u8; desc.uncompressed_size as usize];
                                decompress_block(desc, &comp_scratch, dict_arg, &mut out)?;
                                Ok(out)
                            })
                            .map_err(|e| {
                                io::Error::new(
                                    e.kind(),
                                    format!("Block #{} ({:?}/{:?}): {}", b_idx, desc.filter, desc.codec, e),
                                )
                            });
                        if let Ok(ref raw_vec) = res {
                            chain_prev_tail = if raw_vec.len() >= DICT_CARRY_BYTES {
                                Some(raw_vec[raw_vec.len() - DICT_CARRY_BYTES..].to_vec())
                            } else {
                                Some(raw_vec.clone())
                            };
                        } else {
                            chain_prev_tail = None;
                        }
                        telem_d.blocks_completed.fetch_add(1, Ordering::Relaxed);
                        if is_file_needed[b_idx] {
                            dec_map.lock().unwrap_or_else(|e| e.into_inner()).insert(b_idx, res);
                            let _ = notify.try_send(());
                        }
                    }
                }
            }));
        }
        drop(blk_ready_tx);
        let mut cached_block: Option<(usize, Vec<u8>)> = None;
        let mut last_emit = Instant::now();
        let mut ordered_files = manifest.files.clone();
        ordered_files.sort_by_key(|fe| fe.solid_offset);
        for f in &ordered_files {
            if telem.cancelled.load(Ordering::Relaxed) {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "Operation cancelled by user"));
            }
            if !selection_allows(selected, &f.rel_path) { continue; }
            if last_emit.elapsed() >= Duration::from_millis(80)
                && !telem.cancelled.load(Ordering::Relaxed)
            {
                last_emit = Instant::now();
                let _ = tx.send(WorkerEvent::Phase(
                    if verify_only { "Verifying File BLAKE3".into() } else { "Extracting Files to Disk".into() },
                    f.rel_path.clone(),
                ));
            }
            let safe_rel = sanitize_archive_path(&f.rel_path)?;
            let mut out_file = if !verify_only {
                let p = dest.join(&safe_rel);
                if let Some(parent) = p.parent() { fs::create_dir_all(parent)?; }
                let raw_f = create_output_file_for_profile(&p, &dst_profile)?;
                Some(BufWriter::with_capacity(dst_profile.writer_buffer_bytes.min(1024 * 1024), raw_f))
            } else {
                None
            };
            let mut rem = f.uncompressed_size;
            let mut pos = f.solid_offset;
            let mut file_hasher = blake3::Hasher::new();
            while rem > 0 {
                let b_idx = (pos / manifest.block_size as u64) as usize;
                let b_off = (pos % manifest.block_size as u64) as usize;
                if cached_block.as_ref().map(|(id, _)| *id) != Some(b_idx) {
                    let decoded_vec = loop {
                        if telem.cancelled.load(Ordering::Relaxed) {
                            return Err(io::Error::new(io::ErrorKind::Interrupted, "Operation cancelled by user"));
                        }
                        if let Some(res) = decoded_blocks.lock().unwrap_or_else(|e| e.into_inner()).remove(&b_idx) {
                            break res?;
                        }
                        let _ = blk_ready_rx.recv_timeout(Duration::from_millis(5));
                    };
                    cached_block = Some((b_idx, decoded_vec));
                }
                let Some((_, ref blk)) = cached_block else { continue; };
                if b_off >= blk.len() {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "Solid stream offset exceeds block bounds"));
                }
                let take = (rem.min((blk.len() - b_off) as u64)) as usize;
                let chunk = &blk[b_off..b_off + take];
                if let Some(w) = out_file.as_mut() {
                    write_paced_slice(w, chunk, dst_profile.pacing_chunk_bytes)?;
                }
                file_hasher.update(chunk);
                pos += take as u64;
                rem -= take as u64;
                telem.bytes_ingested.fetch_add(take as u64, Ordering::Relaxed);
                telem.bytes_processed.fetch_add(take as u64, Ordering::Relaxed);
            }
            if let Some(mut w) = out_file {
                w.flush()?;
                drop(w);
                restore_file_metadata(&dest.join(&safe_rel), f.mtime_secs, f.mode_or_attrs);
            }
            if *file_hasher.finalize().as_bytes() != f.blake3_hash {
                return Err(io::Error::new(io::ErrorKind::InvalidData, format!("BLAKE3 failure on '{}'", f.rel_path)));
            }
            extracted_count += 1;
            telem.files_processed.store(extracted_count, Ordering::Relaxed);
        }
        for dh in dec_handles {
            let _ = dh.join();
        }
        Ok(())
    })?;
    let elapsed = t0.elapsed().as_secs_f64().max(1e-6);
    let summary = format!(
        "Done (OXZ) — Successfully {} {} files ({}) in {:.2}s ({:.1} MB/s)",
        if verify_only { "verified" } else { "extracted" },
        extracted_count,
        format_bytes(target_bytes),
        elapsed,
        (target_bytes as f64 / (1024.0 * 1024.0)) / elapsed
    );
    let _ = tx.send(WorkerEvent::Log(summary.clone()));
    let _ = tx.send(WorkerEvent::OperationFinished {
        summary,
        elapsed_secs: elapsed,
    });
    Ok(())
}

pub fn repair_archive_pipeline(
    target: &Path,
    password: Option<&str>,
    telem: &Arc<PipelineTelemetry>,
    tx: &SyncSender<WorkerEvent>,
) -> io::Result<ArchiveManifest> {
    if ArchiveFormat::detect_from_path(target) != ArchiveFormat::Oxz {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Reed-Solomon FEC repair is exclusive to .oxz high-integrity archives.",
        ));
    }
    let t0 = Instant::now();
    let _ = tx.send(WorkerEvent::Phase(
        "Cauchy GF(2^8) Reed-Solomon + BLAKE3 Recovery".into(),
        format!("Scanning shards & reconstructing damaged sectors in {}...", target.display()),
    ));
    let vols = resolve_volume_series(target)?;
    let mut combined = Vec::new();
    let mut sizes = Vec::new();
    for v in &vols {
        let b = fs::read(v)?;
        sizes.push(b.len());
        combined.extend_from_slice(&b);
    }
    telem.total_bytes.store(combined.len() as u64, Ordering::Release);
    let (repaired, total) = repair_archive_buffer(&mut combined)?;
    if repaired > 0 {
        if vols.len() == 1 {
            fs::write(&vols[0], &combined)?;
        } else {
            let mut cur = 0;
            for (i, v) in vols.iter().enumerate() {
                let take = if i + 1 == vols.len() { combined.len() - cur } else { sizes[i].min(combined.len() - cur) };
                fs::write(v, &combined[cur..cur + take])?;
                cur += take;
            }
        }
    }
    telem.bytes_ingested.store(combined.len() as u64, Ordering::Release);
    telem.bytes_processed.store(combined.len() as u64, Ordering::Release);
    let manifest = read_archive_manifest(&vols[0], password)?;
    let elapsed = t0.elapsed().as_secs_f64().max(1e-6);
    let summary = format!("Done — Repaired {}/{} damaged 64 KiB shards (BLAKE3 verified) in {:.3}s.", repaired, total, elapsed);
    let _ = tx.send(WorkerEvent::Log(summary.clone()));
    let _ = tx.send(WorkerEvent::OperationFinished {
        summary,
        elapsed_secs: elapsed,
    });
    Ok(manifest)
}

// ============================================================================
// 9. UNIFIED WINZIP / WINRAR / 7-ZIP SELECTION MODEL & ZEROIZED PASSWORD UI
// ============================================================================

#[derive(Clone, Copy)]
pub struct UiPalette {
    pub canvas: egui::Color32,
    pub surface: egui::Color32,
    pub card: egui::Color32,
    pub border: egui::Color32,
    pub accent: egui::Color32,
    pub accent_text: egui::Color32,
    pub selected_bg: egui::Color32,
    pub success: egui::Color32,
    pub warning: egui::Color32,
    pub danger: egui::Color32,
    pub info: egui::Color32,
    pub text_primary: egui::Color32,
    pub text_muted: egui::Color32,
}

pub const PALETTE_LIGHT: UiPalette = UiPalette {
    canvas: egui::Color32::from_rgb(243, 245, 249),
    surface: egui::Color32::from_rgb(255, 255, 255),
    card: egui::Color32::from_rgb(248, 250, 252),
    border: egui::Color32::from_rgb(212, 219, 230),
    accent: egui::Color32::from_rgb(0, 103, 192),
    accent_text: egui::Color32::from_rgb(255, 255, 255),
    selected_bg: egui::Color32::from_rgb(222, 237, 252),
    success: egui::Color32::from_rgb(16, 124, 65),
    warning: egui::Color32::from_rgb(194, 102, 6),
    danger: egui::Color32::from_rgb(196, 43, 28),
    info: egui::Color32::from_rgb(107, 70, 193),
    text_primary: egui::Color32::from_rgb(20, 24, 31),
    text_muted: egui::Color32::from_rgb(86, 94, 108),
};

pub const PALETTE_DARK: UiPalette = UiPalette {
    canvas: egui::Color32::from_rgb(15, 17, 23),
    surface: egui::Color32::from_rgb(24, 27, 36),
    card: egui::Color32::from_rgb(31, 35, 47),
    border: egui::Color32::from_rgb(50, 56, 74),
    accent: egui::Color32::from_rgb(56, 189, 248),
    accent_text: egui::Color32::from_rgb(12, 16, 24),
    selected_bg: egui::Color32::from_rgb(28, 54, 78),
    success: egui::Color32::from_rgb(52, 211, 153),
    warning: egui::Color32::from_rgb(251, 191, 36),
    danger: egui::Color32::from_rgb(248, 113, 113),
    info: egui::Color32::from_rgb(167, 139, 250),
    text_primary: egui::Color32::from_rgb(240, 244, 250),
    text_muted: egui::Color32::from_rgb(154, 162, 180),
};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum WorkspaceMode {
    PackStaging,
    ArchiveBrowser,
}

#[derive(Clone, Debug)]
struct StagedItem {
    path: PathBuf,
    included: bool,
    is_dir: bool,
    size_bytes: u64,
}

fn file_digest_label(format: ArchiveFormat, file: &FileEntry) -> String {
    match format {
        ArchiveFormat::Oxz => format!(
            "B3:{:02X}{:02X}{:02X}{:02X}",
            file.blake3_hash[0],
            file.blake3_hash[1],
            file.blake3_hash[2],
            file.blake3_hash[3]
        ),
        ArchiveFormat::Tar | ArchiveFormat::TarGz | ArchiveFormat::TarXz | ArchiveFormat::TarZst => {
            "--".to_string()
        }
        _ => format!("CRC:{:08X}", file.legacy_crc32),
    }
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{} B", bytes)
    }
}

fn format_duration(secs: f64) -> String {
    if !secs.is_finite() || secs < 0.0 {
        return "--".into();
    }
    let total = secs.round() as u64;
    let h = total / 3600;
    let m = (total % 3600) / 60;
    let s = total % 60;
    if h > 0 {
        format!("{}h {:02}m {:02}s", h, m, s)
    } else if m > 0 {
        format!("{}m {:02}s", m, s)
    } else {
        format!("{:.1}s", secs)
    }
}

fn dir_size_quick(path: &Path) -> u64 {
    if let Ok(md) = fs::metadata(path) {
        if md.is_file() {
            return md.len();
        }
    }
    0
}

fn rewrite_output_extension(current_path: &str, fmt: ArchiveFormat, split: VolumeSplitOption) -> String {
    let p = Path::new(current_path);
    let target_ext = if fmt == ArchiveFormat::Oxz && split.is_sfx() {
        "exe"
    } else {
        fmt.extension()
    };
    let mut name = p
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("Archive")
        .to_string();
    loop {
        let lower = name.to_ascii_lowercase();
        let mut stripped = false;
        for suffix in [
            ".tar.gz", ".tar.xz", ".tar.zst", ".tgz", ".txz", ".tzst", ".oxz", ".zip", ".7z",
            ".rar", ".exe",
        ] {
            if lower.ends_with(suffix) {
                name.truncate(name.len() - suffix.len());
                stripped = true;
                break;
            }
        }
        if !stripped {
            if let Some(dot) = lower.rfind('.') {
                let ext = &lower[dot + 1..];
                if !ext.is_empty() && ext.chars().all(|c| c.is_ascii_digit()) {
                    name.truncate(dot);
                    stripped = true;
                }
            }
        }
        if !stripped {
            break;
        }
    }
    if name.is_empty() {
        name.push_str("Archive");
    }
    let new_name = format!("{}.{}", name, target_ext);
    p.with_file_name(new_name).to_string_lossy().to_string()
}

/// Overwrites a `String`'s backing heap allocation with zeros before clearing its length.
#[inline(never)]
fn zeroize_string(s: &mut String) {
    // SAFETY: Replacing valid UTF-8 bytes with 0x00 (ASCII NUL) preserves UTF-8 validity before `clear()`.
    unsafe {
        for b in s.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    s.clear();
}

pub struct OxideArchiveApp {
    rx: Receiver<WorkerEvent>,
    tx: SyncSender<WorkerEvent>,
    telem: Arc<PipelineTelemetry>,
    dark_mode: bool,
    applied_dark_mode: Option<bool>,
    mode: WorkspaceMode,
    staged_items: Vec<StagedItem>,
    staging_anchor_idx: Option<usize>,
    archive_anchor_idx: Option<usize>,
    output_path_str: String,
    extract_dest_str: String,
    password_str: String,
    password_confirm_str: String,
    show_password_plain: bool,
    pending_unlock_path: Option<PathBuf>,
    unlock_error_msg: Option<String>,
    unlock_focus_pending: bool,
    search_filter: String,
    format: ArchiveFormat,
    preset: CompressionPreset,
    split: VolumeSplitOption,
    recovery: RecoveryRedundancy,
    open_manifest: Option<ArchiveManifest>,
    checked_archive_files: BTreeSet<String>,
    busy: Arc<AtomicBool>,
    op_started_at: Option<Instant>,
    final_elapsed_secs: Option<f64>,
    last_sample_at: Instant,
    last_sample_bytes: u64,
    current_mb_s: f64,
    eta_mb_s: f64,
    peak_mb_s: f64,
    speed_history: VecDeque<f32>,
    phase_title: String,
    active_item_detail: String,
    status_msg: String,
    logs: VecDeque<String>,
    show_help_modal: bool,
    show_about_modal: bool,
    is_sfx_self_mode: bool,
    archive_tree_mode: bool,
    current_folder_path: String,
    taskbar: TaskbarProgressController,
    sleep_inhibited: bool,
}

impl Drop for OxideArchiveApp {
    fn drop(&mut self) {
        if self.sleep_inhibited {
            set_thread_sleep_inhibited(false);
            self.sleep_inhibited = false;
        }
        zeroize_string(&mut self.password_str);
        zeroize_string(&mut self.password_confirm_str);
    }
}

impl OxideArchiveApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        setup_cleartype(&cc.egui_ctx);
        let (tx, rx) = sync_channel(256);
        let default_dir = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let default_out = default_dir.join("Backup.oxz").to_string_lossy().to_string();
        let default_ext = default_dir.join("Extracted").to_string_lossy().to_string();
        let mut hist = VecDeque::with_capacity(120);
        for _ in 0..80 {
            hist.push_back(0.0_f32);
        }
        let mut app = Self {
            rx,
            tx,
            telem: Arc::new(PipelineTelemetry::new()),
            dark_mode: false,
            applied_dark_mode: None,
            mode: WorkspaceMode::PackStaging,
            staged_items: Vec::new(),
            staging_anchor_idx: None,
            archive_anchor_idx: None,
            output_path_str: default_out,
            extract_dest_str: default_ext,
            password_str: String::new(),
            password_confirm_str: String::new(),
            show_password_plain: false,
            pending_unlock_path: None,
            unlock_error_msg: None,
            unlock_focus_pending: false,
            search_filter: String::new(),
            format: ArchiveFormat::Oxz,
            preset: CompressionPreset::UltraHybridRace,
            split: VolumeSplitOption::SingleFile,
            recovery: RecoveryRedundancy::Percent5,
            open_manifest: None,
            checked_archive_files: BTreeSet::new(),
            busy: Arc::new(AtomicBool::new(false)),
            op_started_at: None,
            final_elapsed_secs: None,
            last_sample_at: Instant::now(),
            last_sample_bytes: 0,
            current_mb_s: 0.0,
            eta_mb_s: 0.0,
            peak_mb_s: 0.0,
            speed_history: hist,
            phase_title: "Idle — Ready".into(),
            active_item_detail: "Add files or folders to pack (.oxz / .zip / .7z), or open an archive.".into(),
            status_msg: "Ready".into(),
            logs: VecDeque::from(vec![format!(
                "[{} v{}] .oxz / .zip / .7z / read-only .rar ready — by {}",
                APP_NAME, APP_VERSION, APP_AUTHOR
            )]),
            show_help_modal: false,
            show_about_modal: false,
            is_sfx_self_mode: false,
            archive_tree_mode: true,
            current_folder_path: String::new(),
            taskbar: TaskbarProgressController::new(),
            sleep_inhibited: false,
        };
        if let Some(sfx_self_path) = detect_embedded_sfx_self() {
            app.is_sfx_self_mode = true;
            app.logs.push_back(format!("[SFX Self-Extractor] Detected archive for {}", sfx_self_path.display()));
            app.open_archive_from_path(sfx_self_path, false);
        } else if let Some(cli_arg) = env::args_os().nth(1) {
            let p = PathBuf::from(cli_arg);
            if p.exists() {
                let ext_lc = p.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
                if matches!(ext_lc.as_str(), "oxz" | "oxd" | "zip" | "7z" | "rar" | "exe" | "001") {
                    app.open_archive_from_path(p, false);
                } else {
                    app.append_staged_paths(vec![p]);
                }
            }
        }
        app
    }

    fn clear_password_state(&mut self) {
        zeroize_string(&mut self.password_str);
        zeroize_string(&mut self.password_confirm_str);
        self.show_password_plain = false;
        self.unlock_error_msg = None;
    }

    fn close_current_archive(&mut self) {
        self.open_manifest = None;
        self.checked_archive_files.clear();
        self.archive_anchor_idx = None;
        self.pending_unlock_path = None;
        self.unlock_focus_pending = false;
        self.clear_password_state();
        self.telem = Arc::new(PipelineTelemetry::new());
        self.op_started_at = None;
        self.final_elapsed_secs = None;
        self.current_mb_s = 0.0;
        self.eta_mb_s = 0.0;
        self.peak_mb_s = 0.0;
        self.taskbar.set_progress(0, 100, TBPF_NOPROGRESS);
        self.current_folder_path.clear();
        self.mode = WorkspaceMode::PackStaging;
        self.phase_title = "Idle — Ready".into();
        self.active_item_detail = "Archive closed & password cleared from memory.".into();
        self.logs.push_back("[Security] Archive closed — password buffer wiped.".into());
    }

    fn reset_telemetry_for_run(&mut self) {
        self.taskbar.set_progress(0, 100, TBPF_INDETERMINATE);
        self.telem = Arc::new(PipelineTelemetry::new());
        self.op_started_at = Some(Instant::now());
        self.final_elapsed_secs = None;
        self.last_sample_at = Instant::now();
        self.last_sample_bytes = 0;
        self.current_mb_s = 0.0;
        self.eta_mb_s = 0.0;
        self.peak_mb_s = 0.0;
        self.speed_history.clear();
        for _ in 0..80 {
            self.speed_history.push_back(0.0_f32);
        }
    }

    fn append_staged_paths(&mut self, paths: Vec<PathBuf>) {
        if paths.is_empty() {
            return;
        }
        let mut added = 0usize;
        for p in paths {
            if !self.staged_items.iter().any(|item| item.path == p) {
                let is_dir = p.is_dir();
                let size_bytes = if is_dir { 0 } else { dir_size_quick(&p) };
                self.staged_items.push(StagedItem {
                    path: p,
                    included: true,
                    is_dir,
                    size_bytes,
                });
                added += 1;
            }
        }
        if added > 0 {
            if self.staged_items.len() == 1 {
                let source = self.staged_items[0].path.clone();
                self.output_path_str =
                    rewrite_output_extension(&source.to_string_lossy(), self.format, self.split);
            }
            self.mode = WorkspaceMode::PackStaging;
            self.active_item_detail = format!("Added {} item(s) — {} checked for compression.", added, self.checked_staged_count());
            self.logs.push_back(format!("[Queue] Added {} item(s) (auto-checked for compression).", added));
        }
    }

    fn checked_staged_count(&self) -> usize {
        self.staged_items.iter().filter(|i| i.included).count()
    }

    fn checked_staged_paths(&self) -> Vec<PathBuf> {
        self.staged_items
            .iter()
            .filter(|i| i.included)
            .map(|i| i.path.clone())
            .collect()
    }

    fn open_archive_from_path(&mut self, path: PathBuf, from_modal_submit: bool) {
        if !from_modal_submit {
            self.clear_password_state();
        }
        self.logs.push_back(format!("[Mount] Reading archive manifest: {}", path.display()));
        let pass = if self.password_str.is_empty() {
            None
        } else {
            Some(self.password_str.as_str())
        };
        match read_archive_manifest(&path, pass) {
            Ok(m) => {
                let count = m.files.len();
                let bytes = m.total_archive_bytes;
                if let Some(parent) = path.parent() {
                    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("Extracted");
                    self.extract_dest_str = parent.join(format!("{}_extracted", stem)).to_string_lossy().to_string();
                }
                self.checked_archive_files = m.files.iter().map(|f| f.rel_path.clone()).collect();
                self.archive_anchor_idx = None;
                self.current_folder_path.clear();
                self.telem = Arc::new(PipelineTelemetry::new());
                self.final_elapsed_secs = None;
                self.current_mb_s = 0.0;
                self.peak_mb_s = 0.0;
                self.open_manifest = Some(m);
                self.pending_unlock_path = None;
                self.unlock_error_msg = None;
                self.unlock_focus_pending = false;
                self.mode = WorkspaceMode::ArchiveBrowser;
                self.phase_title = if self.is_sfx_self_mode {
                    "Self-Extracting Archive Ready".into()
                } else {
                    "Archive Mounted".into()
                };
                self.active_item_detail = format!("{} ({} files checked | {})", path.display(), count, format_bytes(bytes));
            }
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                if !from_modal_submit {
                    self.clear_password_state();
                } else {
                    self.unlock_error_msg = Some(e.to_string());
                }
                self.pending_unlock_path = Some(path);
                self.unlock_focus_pending = true;
                self.phase_title = "Password Required".into();
                self.active_item_detail = e.to_string();
                self.logs.push_back(format!("[Security] {}", e));
            }
            Err(e) => {
                self.pending_unlock_path = None;
                self.unlock_error_msg = None;
                self.unlock_focus_pending = false;
                self.phase_title = "Mount Error".into();
                self.active_item_detail = e.to_string();
                self.logs.push_back(format!("[Error] {}", e));
            }
        }
    }
}

impl eframe::App for OxideArchiveApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let is_busy = self.busy.load(Ordering::Acquire);
        let is_cancelling = self.telem.cancelled.load(Ordering::Relaxed);

        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                WorkerEvent::Phase(title, detail) => {
                    if !self.telem.cancelled.load(Ordering::Relaxed) {
                        self.phase_title = title;
                        self.active_item_detail = detail;
                    } else {
                        self.phase_title = "Cancelling...".into();
                        self.active_item_detail = "Aborting active worker threads & releasing buffers...".into();
                    }
                }
                WorkerEvent::Log(l) => {
                    self.logs.push_back(l);
                    if self.logs.len() > 200 {
                        self.logs.pop_front();
                    }
                }
                WorkerEvent::ArchiveReady(m) => {
                    self.checked_archive_files = m.files.iter().map(|f| f.rel_path.clone()).collect();
                    self.archive_anchor_idx = None;
                    self.current_folder_path.clear();
                    self.open_manifest = Some(m);
                    self.pending_unlock_path = None;
                    self.unlock_error_msg = None;
                    self.unlock_focus_pending = false;
                    self.mode = WorkspaceMode::ArchiveBrowser;
                }
                WorkerEvent::OperationFinished { summary, elapsed_secs } => {
                    self.final_elapsed_secs = Some(elapsed_secs);
                    self.phase_title = "Completed".into();
                    self.active_item_detail = summary.clone();
                    self.status_msg = summary;
                    self.taskbar.set_progress(0, 100, TBPF_NOPROGRESS);
                    if !self.password_str.is_empty() {
                        self.clear_password_state();
                        self.logs.push_back("[Security] Password field cleared after operation completion.".into());
                    }
                }
                WorkerEvent::Error(err) => {
                    if self.final_elapsed_secs.is_none() {
                        self.final_elapsed_secs = self.op_started_at.map(|t| t.elapsed().as_secs_f64());
                    }
                    self.phase_title = if err.contains("cancelled") {
                        "Cancelled".into()
                    } else {
                        "Stopped / Error".into()
                    };
                    self.active_item_detail = err.clone();
                    self.logs.push_back(format!("[Status] {}", err));
                    if err.contains("cancelled") {
                        self.taskbar.set_progress(0, 100, TBPF_NOPROGRESS);
                    } else {
                        self.taskbar.set_progress(100, 100, TBPF_ERROR);
                    }
                    if !self.password_str.is_empty() {
                        self.clear_password_state();
                    }
                }
            }
        }

        let bytes_done = self.telem.bytes_processed.load(Ordering::Relaxed);
        let bytes_ingested = self.telem.bytes_ingested.load(Ordering::Relaxed);
        let bytes_total = self.telem.total_bytes.load(Ordering::Relaxed);
        let bytes_written = self.telem.bytes_written.load(Ordering::Relaxed);
        let files_done = self.telem.files_processed.load(Ordering::Relaxed);
        let files_total = self.telem.total_files.load(Ordering::Relaxed);
        let blocks_done = self.telem.blocks_completed.load(Ordering::Relaxed);
        let blocks_total = self.telem.total_blocks.load(Ordering::Relaxed);

        let effective_bytes = if bytes_done == bytes_ingested {
            bytes_done
        } else {
            ((bytes_ingested * 35 + bytes_done * 65) / 100).max(bytes_done)
        };

        if is_busy {
            if !self.sleep_inhibited {
                set_thread_sleep_inhibited(true);
                self.sleep_inhibited = true;
            }
            if is_cancelling {
                self.taskbar.set_progress(effective_bytes, bytes_total.max(1), TBPF_PAUSED);
            } else if bytes_total > 0 {
                self.taskbar.set_progress(effective_bytes, bytes_total, TBPF_NORMAL);
            } else {
                self.taskbar.set_progress(0, 100, TBPF_INDETERMINATE);
            }
            let dt = self.last_sample_at.elapsed().as_secs_f64();
            let sample_interval = if self.current_mb_s == 0.0 { 0.08 } else { 0.25 };
            if dt >= sample_interval {
                let delta_b = effective_bytes.saturating_sub(self.last_sample_bytes);
                if delta_b > 0 {
                    let inst_mb_s = (delta_b as f64 / (1024.0 * 1024.0)) / dt;
                    self.current_mb_s = if self.current_mb_s == 0.0 {
                        inst_mb_s
                    } else {
                        self.current_mb_s * 0.60 + inst_mb_s * 0.40
                    };
                    if self.current_mb_s > self.peak_mb_s {
                        self.peak_mb_s = self.current_mb_s;
                    }
                    self.eta_mb_s = if self.eta_mb_s == 0.0 {
                        self.current_mb_s
                    } else {
                        self.eta_mb_s * 0.75 + self.current_mb_s * 0.25
                    };
                } else {
                    self.current_mb_s *= 0.5;
                    if self.current_mb_s < 0.05 {
                        self.current_mb_s = 0.0;
                    }
                }
                self.speed_history.push_back(self.current_mb_s as f32);
                if self.speed_history.len() > 80 {
                    self.speed_history.pop_front();
                }
                self.last_sample_at = Instant::now();
                self.last_sample_bytes = effective_bytes;
            }
            ctx.request_repaint_after(Duration::from_millis(33));
        } else {
            if self.sleep_inhibited {
                set_thread_sleep_inhibited(false);
                self.sleep_inhibited = false;
            }
        }

        let dropped: Vec<PathBuf> = ctx.input(|i| i.raw.dropped_files.iter().filter_map(|f| f.path.clone()).collect());
        if !dropped.is_empty() && !is_busy {
            if dropped.len() == 1
                && dropped[0]
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| matches!(e.to_ascii_lowercase().as_str(), "oxz" | "oxd" | "zip" | "7z" | "rar" | "exe" | "001"))
                    .unwrap_or(false)
            {
                self.open_archive_from_path(dropped[0].clone(), false);
            } else {
                self.append_staged_paths(dropped);
            }
        }

        // Keyboard accelerators
        if !is_busy {
            let ctrl = ctx.input(|i| i.modifiers.command || i.modifiers.ctrl);
            let keyboard_free = !ctx.wants_keyboard_input();
            if ctrl && keyboard_free && ctx.input(|i| i.key_pressed(egui::Key::O)) {
                let picked = pick_items_win32(false, false, "Open Archive (.oxz / .zip / .7z / .rar / .001 / .exe)");
                if let Some(p) = picked.into_iter().next() {
                    self.open_archive_from_path(p, false);
                }
            }
            if ctrl && keyboard_free && ctx.input(|i| i.key_pressed(egui::Key::A)) {
                match self.mode {
                    WorkspaceMode::PackStaging => {
                        for item in &mut self.staged_items {
                            item.included = true;
                        }
                    }
                    WorkspaceMode::ArchiveBrowser => {
                        if let Some(ref m) = self.open_manifest {
                            for f in &m.files {
                                self.checked_archive_files.insert(f.rel_path.clone());
                            }
                        }
                    }
                }
            }
            if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
                if self.pending_unlock_path.is_some() {
                    self.pending_unlock_path = None;
                    self.clear_password_state();
                } else if self.show_help_modal {
                    self.show_help_modal = false;
                } else if self.show_about_modal {
                    self.show_about_modal = false;
                }
            }
        }
        let pal = if self.dark_mode { PALETTE_DARK } else { PALETTE_LIGHT };
        if self.applied_dark_mode != Some(self.dark_mode) {
            self.applied_dark_mode = Some(self.dark_mode);
            let mut visuals = if self.dark_mode { egui::Visuals::dark() } else { egui::Visuals::light() };
            visuals.panel_fill = pal.canvas;
            visuals.window_fill = pal.surface;
            visuals.widgets.noninteractive.bg_fill = pal.surface;
            visuals.widgets.inactive.bg_fill = pal.card;
            visuals.widgets.hovered.bg_fill = pal.selected_bg;
            visuals.selection.bg_fill = pal.selected_bg;
            ctx.set_visuals(visuals);
        }

        egui::TopBottomPanel::top("command_ribbon")
            .frame(
                egui::Frame::none()
                    .fill(pal.surface)
                    .stroke(egui::Stroke::new(1.0_f32, pal.border))
                    .inner_margin(egui::Margin::symmetric(10.0_f32, 6.0_f32)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let brand = if self.is_sfx_self_mode {
                        "OXIDE SFX EXTRACTOR"
                    } else {
                        "OXIDE ARCHIVE"
                    };
                    ui.label(
                        egui::RichText::new(brand)
                            .font(egui::FontId::proportional(15.5_f32))
                            .strong()
                            .color(pal.accent),
                    )
                    .on_hover_text(format!(
                        "{} v{} — by {}\n{}",
                        APP_NAME, APP_VERSION, APP_AUTHOR, APP_LICENSE
                    ));
                    ui.label(
                        egui::RichText::new(format!("v{}", APP_VERSION))
                            .color(pal.text_muted)
                            .size(10.0_f32),
                    );
                    ui.separator();
                    if ui
                        .add_enabled(!is_busy, egui::Button::new("📄 Add Files..."))
                        .on_hover_text("Pick files to add to your archive")
                        .clicked()
                    {
                        let picked = pick_items_win32(false, true, "Select Files to Add to Archive");
                        self.append_staged_paths(picked);
                    }
                    if ui
                        .add_enabled(!is_busy, egui::Button::new("📁 Add Folders..."))
                        .on_hover_text("Pick folders to add to your archive")
                        .clicked()
                    {
                        let picked = pick_items_win32(true, true, "Select Folders to Add to Archive");
                        self.append_staged_paths(picked);
                    }
                    if ui
                        .add_enabled(!is_busy, egui::Button::new("📂 Open Archive..."))
                        .on_hover_text("Browse and extract an .oxz, .zip, .7z, .001, or .exe archive")
                        .clicked()
                    {
                        let picked = pick_items_win32(false, false, "Open Archive (.oxz / .zip / .7z / .rar / .001 / .exe)");
                        if let Some(p) = picked.into_iter().next() {
                            self.open_archive_from_path(p, false);
                        }
                    }
                    ui.separator();
                    let has_archive = self.open_manifest.is_some();
                    let checked_arc_count = self.checked_archive_files.len();
                    let ribbon_extract_label = if checked_arc_count > 0 {
                        format!("📤 Extract Checked ({})...", checked_arc_count)
                    } else {
                        "📤 Extract To...".to_string()
                    };
                    if ui
                        .add_enabled(!is_busy && has_archive && checked_arc_count > 0, egui::Button::new(ribbon_extract_label))
                        .on_hover_text("Choose a destination folder and extract all checked files")
                        .clicked()
                    {
                        let picked = pick_items_win32(true, false, "Select Destination Folder for Extraction");
                        if let Some(dest) = picked.into_iter().next() {
                            self.extract_dest_str = dest.to_string_lossy().to_string();
                            if let Some(arc) = self.open_manifest.as_ref().map(|m| m.base_archive_path.clone()) {
                                self.reset_telemetry_for_run();
                                let tx = self.tx.clone();
                                let telem = Arc::clone(&self.telem);
                                let sel = Some(self.checked_archive_files.clone());
                                let pwd = if self.password_str.is_empty() { None } else { Some(self.password_str.clone()) };
                                let busy = Arc::clone(&self.busy);
                                busy.store(true, Ordering::Release);
                                thread::spawn(move || {
                                    if let Err(e) = extract_archive_pipeline(&arc, &dest, sel.as_ref(), false, pwd.as_deref(), &telem, &tx) {
                                        let _ = tx.send(WorkerEvent::Error(e.to_string()));
                                    }
                                    busy.store(false, Ordering::Release);
                                });
                            }
                        }
                    }
                    if ui
                        .add_enabled(!is_busy && has_archive, egui::Button::new("✔ Test Integrity"))
                        .on_hover_text("Verify every file's cryptographic BLAKE3 / CRC32 hash without writing to disk")
                        .clicked()
                    {
                        if let Some(arc) = self.open_manifest.as_ref().map(|m| m.base_archive_path.clone()) {
                            self.reset_telemetry_for_run();
                            let tx = self.tx.clone();
                            let telem = Arc::clone(&self.telem);
                            let dest = PathBuf::from(&self.extract_dest_str);
                            let pwd = if self.password_str.is_empty() { None } else { Some(self.password_str.clone()) };
                            let busy = Arc::clone(&self.busy);
                            busy.store(true, Ordering::Release);
                            thread::spawn(move || {
                                if let Err(e) = extract_archive_pipeline(&arc, &dest, None, true, pwd.as_deref(), &telem, &tx) {
                                    let _ = tx.send(WorkerEvent::Error(e.to_string()));
                                }
                                busy.store(false, Ordering::Release);
                            });
                        }
                    }
                    let can_repair = self
                        .open_manifest
                        .as_ref()
                        .map(|m| m.format == ArchiveFormat::Oxz)
                        .unwrap_or(true);
                    if ui
                        .add_enabled(!is_busy && can_repair, egui::Button::new("🛡 Repair .oxz"))
                        .on_hover_text("Reconstruct damaged .oxz sectors using Cauchy GF(2^8) Reed-Solomon recovery")
                        .clicked()
                    {
                        let target_opt = self
                            .open_manifest
                            .as_ref()
                            .filter(|m| m.format == ArchiveFormat::Oxz)
                            .map(|m| m.base_archive_path.clone())
                            .or_else(|| pick_items_win32(false, false, "Select Damaged .oxz Archive to Repair").into_iter().next());
                        if let Some(target) = target_opt {
                            self.reset_telemetry_for_run();
                            let tx = self.tx.clone();
                            let telem = Arc::clone(&self.telem);
                            let pwd = if self.password_str.is_empty() { None } else { Some(self.password_str.clone()) };
                            let busy = Arc::clone(&self.busy);
                            busy.store(true, Ordering::Release);
                            thread::spawn(move || {
                                match repair_archive_pipeline(&target, pwd.as_deref(), &telem, &tx) {
                                    Ok(m) => {
                                        let _ = tx.send(WorkerEvent::ArchiveReady(m));
                                    }
                                    Err(e) => {
                                        let _ = tx.send(WorkerEvent::Error(e.to_string()));
                                    }
                                }
                                busy.store(false, Ordering::Release);
                            });
                        }
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button(if self.dark_mode { "☀ Light" } else { "🌙 Dark" }).clicked() {
                            self.dark_mode = !self.dark_mode;
                        }
                        if ui.button("ℹ").on_hover_text("About Oxide Archive").clicked() {
                            self.show_about_modal = !self.show_about_modal;
                            if self.show_about_modal {
                                self.show_help_modal = false;
                            }
                        }
                        if ui.button("❓ Help").on_hover_text("Help, formats & shortcuts").clicked() {
                            self.show_help_modal = !self.show_help_modal;
                            if self.show_help_modal {
                                self.show_about_modal = false;
                            }
                        }
                    });
                });
            });

        egui::TopBottomPanel::bottom("telemetry_cockpit")
            .frame(
                egui::Frame::none()
                    .fill(pal.surface)
                    .stroke(egui::Stroke::new(1.0_f32, pal.border))
                    .inner_margin(if is_busy || self.final_elapsed_secs.is_some() {
                        egui::Margin::symmetric(10.0_f32, 8.0_f32)
                    } else {
                        egui::Margin::symmetric(10.0_f32, 5.0_f32)
                    }),
            )
            .show(ctx, |ui| {
                let avail_w = ui.available_width();
                let gap = 8.0_f32;
                let frac = if bytes_total > 0 {
                    (effective_bytes as f32 / bytes_total as f32).clamp(0.0_f32, 1.0_f32)
                } else if self.final_elapsed_secs.is_some() {
                    1.0_f32
                } else {
                    0.0_f32
                };

                if is_busy || self.final_elapsed_secs.is_some() {
                    // FULL ACTIVE TELEMETRY COCKPIT
                    let card_w = ((avail_w - gap * 3.0_f32) * 0.25_f32).max(140.0_f32);
                    let time_sub = if is_cancelling && is_busy {
                        "Aborting active threads...".to_string()
                    } else if is_busy && self.eta_mb_s > 0.1 && bytes_total > effective_bytes {
                        let rem_mb = (bytes_total - effective_bytes) as f64 / (1024.0 * 1024.0);
                        format!("Peak {:.1} MB/s • ETA {}", self.peak_mb_s, format_duration(rem_mb / self.eta_mb_s))
                    } else if let Some(done_s) = self.final_elapsed_secs {
                        format!("Peak {:.1} MB/s • Elapsed {}", self.peak_mb_s, format_duration(done_s))
                    } else if let Some(started) = self.op_started_at {
                        format!("Peak {:.1} MB/s • Elapsed {}", self.peak_mb_s, format_duration(started.elapsed().as_secs_f64()))
                    } else {
                        "Peak 0.0 MB/s • ETA --".into()
                    };
                    let ratio_str = if bytes_done > 0 && bytes_written > 0 {
                        format!("Compressed: {} ({:.2}:1)", format_bytes(bytes_written), bytes_done as f64 / bytes_written as f64)
                    } else {
                        format!("Total Payload: {}", format_bytes(bytes_total))
                    };
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = gap;
                        draw_stat_card(
                            ui,
                            &pal,
                            card_w,
                            "THROUGHPUT SPEED",
                            &format!("{:.1} MB/s", self.current_mb_s),
                            &time_sub,
                            pal.accent,
                        );
                        draw_stat_card(
                            ui,
                            &pal,
                            card_w,
                            "DATA PROCESSED",
                            &format!("{} / {}", format_bytes(effective_bytes), format_bytes(bytes_total)),
                            &ratio_str,
                            pal.success,
                        );
                        draw_stat_card(
                            ui,
                            &pal,
                            card_w,
                            "FILES & SUPER-BLOCKS",
                            &format!("{} / {} files", files_done, files_total),
                            &format!("Solid Blocks: {} / {} (4 MiB)", blocks_done, blocks_total),
                            pal.info,
                        );
                        draw_stat_card(
                            ui,
                            &pal,
                            card_w,
                            "ACTIVE PIPELINE STAGE",
                            &self.phase_title,
                            &self.active_item_detail,
                            pal.warning,
                        );
                    });
                    ui.add_space(6.0_f32);
                    draw_clean_progress_bar(ui, &pal, frac, &self.phase_title);
                    ui.add_space(6.0_f32);
                    let window_peak = self
                        .speed_history
                        .iter()
                        .copied()
                        .fold(0.0_f32, f32::max);
                    let dynamic_scale = (window_peak * 1.25_f32).max(50.0_f32);
                    ui.horizontal(|ui| {
                        let graph_w = (avail_w * 0.44_f32).max(240.0_f32);
                        let log_w = (avail_w - graph_w - gap).max(240.0_f32);
                        ui.vertical(|ui| {
                            ui.set_width(graph_w);
                            draw_throughput_sparkline(ui, &pal, &self.speed_history, dynamic_scale, 62.0_f32);
                        });
                        ui.vertical(|ui| {
                            ui.set_width(log_w);
                            egui::Frame::none()
                                .fill(pal.card)
                                .rounding(4.0_f32)
                                .stroke(egui::Stroke::new(1.0_f32, pal.border))
                                .inner_margin(6.0_f32)
                                .show(ui, |ui| {
                                    ui.set_min_height(50.0_f32);
                                    egui::ScrollArea::vertical()
                                        .max_height(50.0_f32)
                                        .stick_to_bottom(true)
                                        .show(ui, |ui| {
                                            for line in &self.logs {
                                                ui.label(
                                                    egui::RichText::new(line)
                                                        .family(egui::FontFamily::Monospace)
                                                        .color(pal.text_muted)
                                                        .size(11.0_f32),
                                                );
                                            }
                                        });
                                });
                        });
                    });
                } else {
                    // SLIM ADAPTIVE HARDWARE STATUS STRIP (IDLE)
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("⚡ Engine Ready")
                                .strong()
                                .color(pal.accent)
                                .size(12.0_f32),
                        );
                        ui.separator();
                        ui.label(
                            egui::RichText::new("Hardware-aware I/O profile active • Parallel compression • BLAKE3 integrity")
                                .color(pal.text_muted)
                                .size(11.5_f32),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let last_log = self.logs.back().cloned().unwrap_or_else(|| "No active operations.".into());
                            ui.label(
                                egui::RichText::new(format!("Last Event: {}", last_log))
                                    .color(pal.text_muted)
                                    .size(11.0_f32),
                            );
                        });
                    });
                }
            });

        egui::SidePanel::left("compression_sidebar")
            .resizable(false)
            .exact_width(320.0_f32)
            .frame(
                egui::Frame::none()
                    .fill(pal.canvas)
                    .inner_margin(egui::Margin {
                        left: 10.0_f32,
                        right: 6.0_f32,
                        top: 8.0_f32,
                        bottom: 8.0_f32,
                    }),
            )
            .show(ctx, |ui| {
                egui::Frame::none()
                    .fill(pal.surface)
                    .rounding(6.0_f32)
                    .stroke(egui::Stroke::new(1.0_f32, pal.border))
                    .inner_margin(12.0_f32)
                    .show(ui, |ui| {
                        ui.set_min_height(ui.available_height());
                        match self.mode {
                            WorkspaceMode::PackStaging => {
                                ui.label(egui::RichText::new("ARCHIVE SETTINGS").strong().color(pal.accent).size(12.5_f32));
                                ui.separator();
                                ui.add_space(4.0_f32);
                                ui.label(egui::RichText::new("Container Format:").color(pal.text_muted).size(11.5_f32));
                                let prev_fmt = self.format;
                                egui::ComboBox::from_id_source("format_cb")
                                    .width(280.0_f32)
                                    .selected_text(self.format.label())
                                    .show_ui(ui, |ui| {
                                        ui.selectable_value(&mut self.format, ArchiveFormat::Oxz, ArchiveFormat::Oxz.label());
                                        ui.selectable_value(&mut self.format, ArchiveFormat::Zip, ArchiveFormat::Zip.label());
                                        ui.selectable_value(&mut self.format, ArchiveFormat::SevenZ, ArchiveFormat::SevenZ.label());
                                        ui.selectable_value(&mut self.format, ArchiveFormat::Tar, ArchiveFormat::Tar.label());
                                        ui.selectable_value(&mut self.format, ArchiveFormat::TarGz, ArchiveFormat::TarGz.label());
                                        ui.selectable_value(&mut self.format, ArchiveFormat::TarXz, ArchiveFormat::TarXz.label());
                                        ui.selectable_value(&mut self.format, ArchiveFormat::TarZst, ArchiveFormat::TarZst.label());
                                    });
                                if self.format != prev_fmt {
                                    if self.format != ArchiveFormat::Oxz {
                                        self.split = VolumeSplitOption::SingleFile;
                                        self.recovery = RecoveryRedundancy::None;
                                    } else if self.recovery == RecoveryRedundancy::None {
                                        self.recovery = RecoveryRedundancy::Percent5;
                                    }
                                    if !self.format.supports_encryption() {
                                        self.clear_password_state();
                                    }
                                    self.output_path_str = rewrite_output_extension(&self.output_path_str, self.format, self.split);
                                }
                                ui.add_space(6.0_f32);
                                ui.label(egui::RichText::new("Save Archive As:").color(pal.text_muted).size(11.5_f32));
                                ui.horizontal(|ui| {
                                    ui.add(egui::TextEdit::singleline(&mut self.output_path_str).desired_width(242.0_f32));
                                    if ui.button("📁").on_hover_text("Choose destination folder").clicked() {
                                        if let Some(dir) = pick_items_win32(true, false, "Select Output Directory").into_iter().next() {
                                            let file_name = Path::new(&self.output_path_str)
                                                .file_name()
                                                .and_then(|s| s.to_str())
                                                .unwrap_or("Backup.oxz");
                                            self.output_path_str = dir.join(file_name).to_string_lossy().to_string();
                                        }
                                    }
                                });
                                ui.add_space(6.0_f32);
                                ui.label(egui::RichText::new("Compression Engine:").color(pal.text_muted).size(11.5_f32));
                                egui::ComboBox::from_id_source("preset_cb")
                                    .width(280.0_f32)
                                    .selected_text(self.preset.label())
                                    .show_ui(ui, |ui| {
                                        ui.selectable_value(&mut self.preset, CompressionPreset::UltraHybridRace, CompressionPreset::UltraHybridRace.label());
                                        ui.selectable_value(&mut self.preset, CompressionPreset::BalancedZstd, CompressionPreset::BalancedZstd.label());
                                        ui.selectable_value(&mut self.preset, CompressionPreset::FastZstd, CompressionPreset::FastZstd.label());
                                        ui.selectable_value(&mut self.preset, CompressionPreset::Store, CompressionPreset::Store.label());
                                    });
                                let is_oxz = self.format == ArchiveFormat::Oxz;
                                if is_oxz {
                                    ui.add_space(6.0_f32);
                                    ui.label(egui::RichText::new("Volume Splitting / SFX (.oxz):").color(pal.text_muted).size(11.5_f32));
                                    let prev_split = self.split;
                                    egui::ComboBox::from_id_source("split_cb")
                                        .width(280.0_f32)
                                        .selected_text(self.split.label())
                                        .show_ui(ui, |ui| {
                                            ui.selectable_value(&mut self.split, VolumeSplitOption::SingleFile, VolumeSplitOption::SingleFile.label());
                                            ui.selectable_value(&mut self.split, VolumeSplitOption::Mb100, VolumeSplitOption::Mb100.label());
                                            ui.selectable_value(&mut self.split, VolumeSplitOption::Mb700, VolumeSplitOption::Mb700.label());
                                            ui.selectable_value(&mut self.split, VolumeSplitOption::Mb4096, VolumeSplitOption::Mb4096.label());
                                            ui.selectable_value(&mut self.split, VolumeSplitOption::SelfExtractingExe, VolumeSplitOption::SelfExtractingExe.label());
                                        });
                                    if self.split != prev_split {
                                        self.output_path_str = rewrite_output_extension(&self.output_path_str, self.format, self.split);
                                    }
                                    ui.add_space(6.0_f32);
                                    ui.label(egui::RichText::new("Reed-Solomon Recovery (.oxz):").color(pal.text_muted).size(11.5_f32));
                                    egui::ComboBox::from_id_source("fec_cb")
                                        .width(280.0_f32)
                                        .selected_text(self.recovery.label())
                                        .show_ui(ui, |ui| {
                                            ui.selectable_value(&mut self.recovery, RecoveryRedundancy::None, RecoveryRedundancy::None.label());
                                            ui.selectable_value(&mut self.recovery, RecoveryRedundancy::Percent3, RecoveryRedundancy::Percent3.label());
                                            ui.selectable_value(&mut self.recovery, RecoveryRedundancy::Percent5, RecoveryRedundancy::Percent5.label());
                                            ui.selectable_value(&mut self.recovery, RecoveryRedundancy::Percent10, RecoveryRedundancy::Percent10.label());
                                        });
                                }
                                if self.format.supports_encryption() {
                                    ui.add_space(6.0_f32);
                                    ui.label(egui::RichText::new("Password Encryption (AES-256 / ChaCha20):").color(pal.text_muted).size(11.5_f32));
                                    ui.horizontal(|ui| {
                                        let input_w = if self.password_str.is_empty() { 246.0_f32 } else { 212.0_f32 };
                                        ui.add_enabled(
                                            !is_busy,
                                            egui::TextEdit::singleline(&mut self.password_str)
                                                .password(!self.show_password_plain)
                                                .hint_text("Password (optional)")
                                                .desired_width(input_w),
                                        );
                                        if ui
                                            .button(if self.show_password_plain { "🙈" } else { "👁" })
                                            .on_hover_text("Show / hide password")
                                            .clicked()
                                        {
                                            self.show_password_plain = !self.show_password_plain;
                                        }
                                        if !self.password_str.is_empty()
                                            && ui
                                                .add_enabled(!is_busy, egui::Button::new("✖"))
                                                .on_hover_text("Clear password")
                                                .clicked()
                                        {
                                            self.clear_password_state();
                                        }
                                    });
                                    let passwords_mismatch = !self.password_str.is_empty()
                                        && self.password_str != self.password_confirm_str;
                                    if !self.password_str.is_empty() {
                                        ui.add_space(3.0_f32);
                                        ui.horizontal(|ui| {
                                            ui.add_enabled(
                                                !is_busy,
                                                egui::TextEdit::singleline(&mut self.password_confirm_str)
                                                    .password(!self.show_password_plain)
                                                    .hint_text("Confirm password")
                                                    .desired_width(246.0_f32),
                                            );
                                            if passwords_mismatch {
                                                ui.label(egui::RichText::new("⚠ Mismatch").color(pal.danger).size(11.0_f32));
                                            } else if !self.password_confirm_str.is_empty() {
                                                ui.label(egui::RichText::new("✓ Match").color(pal.success).size(11.0_f32));
                                            }
                                        });
                                    }
                                }
                                ui.add_space(10.0_f32);
                                let passwords_mismatch = self.format.supports_encryption()
                                    && !self.password_str.is_empty()
                                    && self.password_str != self.password_confirm_str;
                                let checked_count = self.checked_staged_count();
                                if !is_busy {
                                    let can_pack = checked_count > 0 && !passwords_mismatch;
                                    let btn_text = if can_pack {
                                        format!("⚡ PACK .{} ({} ITEMS)", self.format.extension().to_ascii_uppercase(), checked_count)
                                    } else {
                                        "⚡ SELECT ITEMS TO COMPRESS".to_string()
                                    };
                                    let pack_btn = egui::Button::new(
                                        egui::RichText::new(btn_text)
                                            .strong()
                                            .color(pal.accent_text)
                                            .size(13.0_f32),
                                    )
                                    .fill(if can_pack { pal.accent } else { pal.border })
                                    .min_size(egui::vec2(280.0_f32, 34.0_f32));
                                    if ui.add_enabled(can_pack, pack_btn).clicked() {
                                        let inp = self.checked_staged_paths();
                                        self.reset_telemetry_for_run();
                                        let tx = self.tx.clone();
                                        let telem = Arc::clone(&self.telem);
                                        let out = PathBuf::from(&self.output_path_str);
                                        let fmt = self.format;
                                        let pr = self.preset;
                                        let sp = self.split;
                                        let rec = self.recovery;
                                        let pwd = self.password_str.clone();
                                        let busy = Arc::clone(&self.busy);
                                        busy.store(true, Ordering::Release);
                                        thread::spawn(move || {
                                            let pass = if pwd.is_empty() { None } else { Some(pwd.as_str()) };
                                            match compress_archive_pipeline(&inp, &out, fmt, pr, sp, rec, pass, &telem, &tx) {
                                                Ok(manifest) => {
                                                    let _ = tx.send(WorkerEvent::ArchiveReady(manifest));
                                                }
                                                Err(e) => {
                                                    let _ = tx.send(WorkerEvent::Error(e.to_string()));
                                                }
                                            }
                                            busy.store(false, Ordering::Release);
                                        });
                                    }
                                } else {
                                    let cancel_label = if is_cancelling {
                                        "⏳ CANCELLING..."
                                    } else {
                                        "■ CANCEL OPERATION"
                                    };
                                    let cancel_btn = egui::Button::new(
                                        egui::RichText::new(cancel_label)
                                            .strong()
                                            .color(pal.accent_text)
                                            .size(13.0_f32),
                                    )
                                    .fill(if is_cancelling { pal.warning } else { pal.danger })
                                    .min_size(egui::vec2(280.0_f32, 34.0_f32));
                                    if ui.add_enabled(!is_cancelling, cancel_btn).clicked() {
                                        self.telem.cancelled.store(true, Ordering::Release);
                                        self.phase_title = "Cancelling...".into();
                                        self.active_item_detail = "Aborting active worker threads & releasing buffers...".into();
                                    }
                                }
                                ui.add_space(10.0_f32);
                                ui.separator();
                                ui.label(egui::RichText::new("FORMAT SUPPORT").strong().color(pal.text_muted).size(11.0_f32));
                                ui.add_space(4.0_f32);
                                egui::Frame::none()
                                    .fill(pal.card)
                                    .rounding(4.0_f32)
                                    .inner_margin(8.0_f32)
                                    .show(ui, |ui| {
                                        ui.set_width(264.0_f32);
                                        ui.label(egui::RichText::new("• .oxz: Zstd/LZMA2 + BLAKE3 + Cauchy RS FEC").size(11.0_f32).color(pal.accent));
                                        ui.label(egui::RichText::new("• .zip: Universal OS & Explorer interchange").size(11.0_f32).color(pal.text_muted));
                                        ui.label(egui::RichText::new("• .7z: Standard 7-Zip LZMA2 interoperability").size(11.0_f32).color(pal.text_muted));
                                        ui.label(egui::RichText::new("• .rar: Extract/list/test only (built-in UnRAR)").size(11.0_f32).color(pal.text_muted));
                                        ui.label(egui::RichText::new("• .tar / .tar.gz / .tar.xz / .tar.zst: Portable POSIX TAR archives").size(11.0_f32).color(pal.text_muted));
                                    });
                            }
                            WorkspaceMode::ArchiveBrowser => {
                                // CONTEXT-AWARE ARCHIVE INSPECTOR SIDEBAR
                                ui.label(egui::RichText::new("ARCHIVE INSPECTOR").strong().color(pal.accent).size(12.5_f32));
                                ui.separator();
                                ui.add_space(4.0_f32);
                                if let Some(m) = self.open_manifest.clone() {
                                    let total_uncompressed: u64 = m.files.iter().map(|f| f.uncompressed_size).sum();
                                    let archive_name = m.base_archive_path.file_name().and_then(|s| s.to_str()).unwrap_or("Archive");
                                    ui.label(egui::RichText::new("Loaded Archive:").color(pal.text_muted).size(11.0_f32));
                                    ui.label(egui::RichText::new(archive_name).strong().size(13.0_f32).color(pal.accent));
                                    ui.add_space(6.0_f32);
                                    egui::Frame::none()
                                        .fill(pal.card)
                                        .rounding(4.0_f32)
                                        .inner_margin(8.0_f32)
                                        .show(ui, |ui| {
                                            ui.set_width(264.0_f32);
                                            let fmt_str = match m.format {
                                                ArchiveFormat::Oxz => "Native OXZ (Solid)",
                                                ArchiveFormat::Zip => "Standard ZIP",
                                                ArchiveFormat::SevenZ => "Standard 7-Zip",
                                                ArchiveFormat::Rar => "RAR (Extract/Test Only)",
                                                ArchiveFormat::Tar => "POSIX TAR",
                                                ArchiveFormat::TarGz => "TAR.GZ (Gzip)",
                                                ArchiveFormat::TarXz => "TAR.XZ (XZ)",
                                                ArchiveFormat::TarZst => "TAR.ZST (Zstandard)",
                                            };
                                            ui.label(egui::RichText::new(format!("• Format: {}", fmt_str)).size(11.0_f32).strong());
                                            ui.label(egui::RichText::new(format!("• Total Files: {}", m.files.len())).size(11.0_f32));
                                            ui.label(egui::RichText::new(format!("• Uncompressed: {}", format_bytes(total_uncompressed))).size(11.0_f32));
                                            ui.label(egui::RichText::new(format!("• Archive Size: {}", format_bytes(m.total_archive_bytes))).size(11.0_f32));
                                            if total_uncompressed > 0 && m.total_archive_bytes > 0 {
                                                let saved_pct = if total_uncompressed > m.total_archive_bytes {
                                                    ((total_uncompressed - m.total_archive_bytes) as f64 / total_uncompressed as f64) * 100.0
                                                } else {
                                                    0.0
                                                };
                                                ui.label(egui::RichText::new(format!("• Space Saved: {:.1}%", saved_pct)).color(pal.success).size(11.0_f32).strong());
                                            }
                                        });
                                    ui.add_space(6.0_f32);
                                    ui.label(egui::RichText::new("Integrity & Protection:").color(pal.text_muted).size(11.0_f32));
                                    egui::Frame::none()
                                        .fill(pal.card)
                                        .rounding(4.0_f32)
                                        .inner_margin(8.0_f32)
                                        .show(ui, |ui| {
                                            ui.set_width(264.0_f32);
                                            let enc_str = if m.is_encrypted { "🔒 Encrypted (Authenticated)" } else { "🔓 None (Plaintext)" };
                                            ui.label(egui::RichText::new(format!("• Cipher: {}", enc_str)).size(11.0_f32));
                                            if m.format == ArchiveFormat::Oxz {
                                                let fec_str = if m.recovery_bytes > 0 {
                                                    format!("🛡 Cauchy RS ({})", format_bytes(m.recovery_bytes))
                                                } else {
                                                    "None".to_string()
                                                };
                                                ui.label(egui::RichText::new(format!("• Recovery: {}", fec_str)).size(11.0_f32));
                                                ui.label(egui::RichText::new(format!("• Volumes: {}", m.volume_paths.len())).size(11.0_f32));
                                                if m.is_sfx {
                                                    ui.label(egui::RichText::new("• Type: ⚡ Self-Extracting SFX").color(pal.accent).size(11.0_f32));
                                                }
                                            }
                                    });
                                    ui.add_space(10.0_f32);
                                    if m.is_encrypted {
                                        ui.label(egui::RichText::new("Archive Password:").color(pal.text_muted).size(11.0_f32));
                                        ui.add_space(4.0_f32);
                                        ui.horizontal(|ui| {
                                            ui.add_enabled(
                                                !is_busy,
                                                egui::TextEdit::singleline(&mut self.password_str)
                                                    .password(!self.show_password_plain)
                                                    .hint_text("Enter password to test / extract")
                                                    .desired_width(214.0_f32),
                                            );
                                            if ui
                                                .button(if self.show_password_plain { "🙈" } else { "👁" })
                                                .on_hover_text("Show / hide password")
                                                .clicked()
                                            {
                                                self.show_password_plain = !self.show_password_plain;
                                            }
                                        });
                                        if self.password_str.is_empty() {
                                            ui.label(
                                                egui::RichText::new("Password required for integrity tests and extraction.")
                                                    .color(pal.warning)
                                                    .size(10.5_f32),
                                            );
                                        }
                                        ui.add_space(8.0_f32);
                                    }
                                    ui.label(egui::RichText::new("Inspector Actions:").color(pal.text_muted).size(11.0_f32));
                                    ui.add_space(4.0_f32);
                                    let checked_arc = self.checked_archive_files.len();
                                    let total_arc = m.files.len();
                                    let extract_btn_text = if checked_arc == 0 {
                                        "📤 EXTRACT ALL".to_string()
                                    } else if checked_arc == total_arc {
                                        format!("📤 EXTRACT ALL ({})", checked_arc)
                                    } else {
                                        format!("📤 EXTRACT CHECKED ({}/{})", checked_arc, total_arc)
                                    };
                                    let extract_btn = egui::Button::new(
                                        egui::RichText::new(extract_btn_text)
                                            .strong()
                                            .color(pal.accent_text)
                                            .size(12.5_f32),
                                    )
                                    .fill(pal.accent)
                                    .min_size(egui::vec2(280.0_f32, 32.0_f32));
                                    if ui.add_enabled(!is_busy && total_arc > 0, extract_btn).clicked() {
                                        let picked = pick_items_win32(true, false, "Select Destination Folder for Extraction");
                                        if let Some(dest) = picked.into_iter().next() {
                                            self.extract_dest_str = dest.to_string_lossy().to_string();
                                            self.reset_telemetry_for_run();
                                            let tx = self.tx.clone();
                                            let telem = Arc::clone(&self.telem);
                                            let sel = if checked_arc > 0 && checked_arc < total_arc {
                                                Some(self.checked_archive_files.clone())
                                            } else {
                                                None
                                            };
                                            let pwd = if self.password_str.is_empty() { None } else { Some(self.password_str.clone()) };
                                            let busy = Arc::clone(&self.busy);
                                            let arc = m.base_archive_path.clone();
                                            busy.store(true, Ordering::Release);
                                            thread::spawn(move || {
                                                if let Err(e) = extract_archive_pipeline(&arc, &dest, sel.as_ref(), false, pwd.as_deref(), &telem, &tx) {
                                                    let _ = tx.send(WorkerEvent::Error(e.to_string()));
                                                }
                                                busy.store(false, Ordering::Release);
                                            });
                                        }
                                    }
                                    ui.add_space(4.0_f32);
                                    let test_btn = egui::Button::new(
                                        egui::RichText::new("✔ TEST INTEGRITY")
                                            .strong()
                                            .size(12.0_f32),
                                    ).min_size(egui::vec2(280.0_f32, 28.0_f32));
                                    if ui.add_enabled(!is_busy, test_btn).clicked() {
                                        self.reset_telemetry_for_run();
                                        let tx = self.tx.clone();
                                        let telem = Arc::clone(&self.telem);
                                        let dest = PathBuf::from(&self.extract_dest_str);
                                        let pwd = if self.password_str.is_empty() { None } else { Some(self.password_str.clone()) };
                                        let busy = Arc::clone(&self.busy);
                                        let arc = m.base_archive_path.clone();
                                        busy.store(true, Ordering::Release);
                                        thread::spawn(move || {
                                            if let Err(e) = extract_archive_pipeline(&arc, &dest, None, true, pwd.as_deref(), &telem, &tx) {
                                                let _ = tx.send(WorkerEvent::Error(e.to_string()));
                                            }
                                            busy.store(false, Ordering::Release);
                                        });
                                    }
                                    if m.format == ArchiveFormat::Oxz {
                                        ui.add_space(4.0_f32);
                                        let repair_btn = egui::Button::new(
                                            egui::RichText::new("🛡 RUN FEC REPAIR")
                                                .strong()
                                                .size(12.0_f32),
                                        ).min_size(egui::vec2(280.0_f32, 28.0_f32));
                                        if ui.add_enabled(!is_busy, repair_btn).clicked() {
                                            self.reset_telemetry_for_run();
                                            let tx = self.tx.clone();
                                            let telem = Arc::clone(&self.telem);
                                            let pwd = if self.password_str.is_empty() { None } else { Some(self.password_str.clone()) };
                                            let busy = Arc::clone(&self.busy);
                                            let target = m.base_archive_path.clone();
                                            busy.store(true, Ordering::Release);
                                            thread::spawn(move || {
                                                match repair_archive_pipeline(&target, pwd.as_deref(), &telem, &tx) {
                                                    Ok(m) => {
                                                        let _ = tx.send(WorkerEvent::ArchiveReady(m));
                                                    }
                                                    Err(e) => {
                                                        let _ = tx.send(WorkerEvent::Error(e.to_string()));
                                                    }
                                                }
                                                busy.store(false, Ordering::Release);
                                            });
                                        }
                                    }
                                    ui.add_space(6.0_f32);
                                    ui.separator();
                                    if ui.add_enabled(!is_busy, egui::Button::new("✖ Close Archive").min_size(egui::vec2(280.0_f32, 26.0_f32))).clicked() {
                                        self.close_current_archive();
                                    }
                                } else {
                                    ui.label(egui::RichText::new("No archive is currently open.").color(pal.text_muted).size(12.0_f32));
                                    ui.add_space(8.0_f32);
                                    if ui.add_enabled(!is_busy, egui::Button::new("📂 Open Archive...").min_size(egui::vec2(280.0_f32, 30.0_f32))).clicked() {
                                        let picked = pick_items_win32(false, false, "Open Archive (.oxz / .zip / .7z / .rar / .001 / .exe)");
                                        if let Some(p) = picked.into_iter().next() {
                                            self.open_archive_from_path(p, false);
                                        }
                                    }
                                }
                            }
                        }
                    });
            });

        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(pal.canvas)
                    .inner_margin(egui::Margin {
                        left: 4.0_f32,
                        right: 10.0_f32,
                        top: 8.0_f32,
                        bottom: 8.0_f32,
                    }),
            )
            .show(ctx, |ui| {
                egui::Frame::none()
                    .fill(pal.surface)
                    .rounding(6.0_f32)
                    .stroke(egui::Stroke::new(1.0_f32, pal.border))
                    .inner_margin(10.0_f32)
                    .show(ui, |ui| {
                        let checked_staged = self.checked_staged_count();
                        let total_staged = self.staged_items.len();
                        ui.horizontal(|ui| {
                            if ui
                                .selectable_label(
                                    self.mode == WorkspaceMode::PackStaging,
                                    egui::RichText::new(format!("📋 Files to Compress ({}/{} checked)", checked_staged, total_staged)).strong(),
                                )
                                .clicked()
                            {
                                self.mode = WorkspaceMode::PackStaging;
                            }
                            let arc_label = match &self.open_manifest {
                                Some(m) => format!(
                                    "📦 Archive Contents ({}/{} checked)",
                                    self.checked_archive_files.len(),
                                    m.files.len()
                                ),
                                None => "📦 Archive Contents (None)".to_string(),
                            };
                            if ui
                                .selectable_label(
                                    self.mode == WorkspaceMode::ArchiveBrowser,
                                    egui::RichText::new(arc_label).strong(),
                                )
                                .clicked()
                            {
                                self.mode = WorkspaceMode::ArchiveBrowser;
                            }
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                let filter_w = ui.available_width().clamp(110.0_f32, 180.0_f32);
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.search_filter)
                                        .hint_text("🔍 Filter items...")
                                        .desired_width(filter_w),
                                );
                            });
                        });
                        ui.separator();
                        let shift_held = ctx.input(|i| i.modifiers.shift);
                        match self.mode {
                            WorkspaceMode::PackStaging => {
                                ui.horizontal_wrapped(|ui| {
                                    if ui.add_enabled(!is_busy, egui::Button::new("📄 + Files")).clicked() {
                                        let picked = pick_items_win32(false, true, "Select Files to Stage");
                                        self.append_staged_paths(picked);
                                    }
                                    if ui.add_enabled(!is_busy, egui::Button::new("📁 + Folders")).clicked() {
                                        let picked = pick_items_win32(true, true, "Select Folders to Stage");
                                        self.append_staged_paths(picked);
                                    }
                                    ui.separator();
                                    if ui
                                        .add_enabled(!is_busy && !self.staged_items.is_empty(), egui::Button::new("☑ Check All"))
                                        .clicked()
                                    {
                                        for item in &mut self.staged_items {
                                            item.included = true;
                                        }
                                    }
                                    if ui
                                        .add_enabled(!is_busy && checked_staged > 0, egui::Button::new("☐ Uncheck All"))
                                        .clicked()
                                    {
                                        for item in &mut self.staged_items {
                                            item.included = false;
                                        }
                                    }
                                    if ui
                                        .add_enabled(!is_busy && checked_staged > 0, egui::Button::new("🗑 Remove Checked"))
                                        .clicked()
                                    {
                                        self.staged_items.retain(|item| !item.included);
                                        self.staging_anchor_idx = None;
                                    }
                                    if ui
                                        .add_enabled(!is_busy && !self.staged_items.is_empty(), egui::Button::new("🧹 Clear List"))
                                        .clicked()
                                    {
                                        self.staged_items.clear();
                                        self.staging_anchor_idx = None;
                                    }
                                });
                                ui.add_space(4.0_f32);
                                let all_checked = !self.staged_items.is_empty() && checked_staged == total_staged;
                                let mut master_checked = all_checked;
                                let master_indeterminate = checked_staged > 0 && checked_staged < total_staged;
                                egui::Frame::none().fill(pal.card).inner_margin(5.0_f32).show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        let cb = egui::Checkbox::without_text(&mut master_checked).indeterminate(master_indeterminate);
                                        if ui.add_enabled(!is_busy && !self.staged_items.is_empty(), cb).clicked() {
                                            let next_state = !all_checked;
                                            for item in &mut self.staged_items {
                                                item.included = next_state;
                                            }
                                        }
                                        let right_col_w = 96.0_f32;
                                        let left_hdr_w = (ui.available_width() - right_col_w - 8.0_f32).max(60.0_f32);
                                        ui.add_sized(
                                            [left_hdr_w, 18.0_f32],
                                            egui::Label::new(
                                                egui::RichText::new("Include   Source File / Folder Path")
                                                    .strong()
                                                    .color(pal.text_muted)
                                                    .size(11.5_f32),
                                            )
                                            .truncate(true),
                                        );
                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                            ui.add_sized(
                                                [right_col_w, 18.0_f32],
                                                egui::Label::new(
                                                    egui::RichText::new("Size")
                                                        .strong()
                                                        .color(pal.text_muted)
                                                        .size(11.5_f32),
                                                )
                                                .truncate(true),
                                            );
                                        });
                                    });
                                });
                                let filter_lc = self.search_filter.to_lowercase();
                                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                                    if self.staged_items.is_empty() {
                                        ui.add_space(32.0_f32);
                                        ui.vertical_centered(|ui| {
                                            ui.label(
                                                egui::RichText::new("Your compression list is empty.")
                                                    .size(14.0_f32)
                                                    .strong()
                                                    .color(pal.text_muted),
                                            );
                                            ui.add_space(4.0_f32);
                                            ui.label(
                                                egui::RichText::new("Click '+ Files' or '+ Folders' above, or drag & drop items anywhere in this window.")
                                                    .size(12.0_f32)
                                                    .color(pal.text_muted),
                                            );
                                        });
                                    } else {
                                        let mut toggle_range: Option<(usize, usize, bool)> = None;
                                        for idx in 0..self.staged_items.len() {
                                            let disp = self.staged_items[idx].path.to_string_lossy().to_string();
                                            if !filter_lc.is_empty() && !disp.to_lowercase().contains(&filter_lc) {
                                                continue;
                                            }
                                            let is_dir = self.staged_items[idx].is_dir;
                                            let icon = if is_dir { "📁 FOLDER" } else { "📄 FILE" };
                                            let size_str = if is_dir {
                                                "Folder Tree".to_string()
                                            } else {
                                                format_bytes(self.staged_items[idx].size_bytes)
                                            };
                                            let row_bg = if self.staged_items[idx].included {
                                                pal.selected_bg
                                            } else {
                                                egui::Color32::TRANSPARENT
                                            };
                                            egui::Frame::none()
                                                .fill(row_bg)
                                                .rounding(3.0_f32)
                                                .inner_margin(egui::Margin::symmetric(5.0_f32, 3.0_f32))
                                                .show(ui, |ui| {
                                                    ui.horizontal(|ui| {
                                                        let mut checked = self.staged_items[idx].included;
                                                        let cb_resp = ui.add_enabled(!is_busy, egui::Checkbox::without_text(&mut checked));
                                                        let right_col_w = 96.0_f32;
                                                        let path_col_w = (ui.available_width() - right_col_w - 8.0_f32).max(60.0_f32);
                                                        let lbl_resp = ui.add_sized(
                                                            [path_col_w, 18.0_f32],
                                                            egui::Label::new(format!("{}  {}", icon, disp))
                                                                .truncate(true)
                                                                .sense(egui::Sense::click()),
                                                        );
                                                        lbl_resp.clone().on_hover_text(&disp);
                                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                            ui.add_sized(
                                                                [right_col_w, 18.0_f32],
                                                                egui::Label::new(
                                                                    egui::RichText::new(&size_str)
                                                                        .color(pal.text_muted)
                                                                        .size(11.5_f32),
                                                                )
                                                                .truncate(true),
                                                            );
                                                        });
                                                        if !is_busy && (cb_resp.clicked() || lbl_resp.clicked()) {
                                                            let target_state = if cb_resp.clicked() {
                                                                checked
                                                            } else {
                                                                !self.staged_items[idx].included
                                                            };
                                                            if shift_held {
                                                                if let Some(anchor) = self.staging_anchor_idx {
                                                                    toggle_range = Some((anchor.min(idx), anchor.max(idx), target_state));
                                                                } else {
                                                                    self.staged_items[idx].included = target_state;
                                                                }
                                                            } else {
                                                                self.staged_items[idx].included = target_state;
                                                            }
                                                            self.staging_anchor_idx = Some(idx);
                                                        }
                                                    });
                                                });
                                        }
                                        if let Some((lo, hi, state)) = toggle_range {
                                            for item in &mut self.staged_items[lo..=hi] {
                                                item.included = state;
                                            }
                                        }
                                    }
                                });
                            }
                            WorkspaceMode::ArchiveBrowser => {
                                if let Some(m) = self.open_manifest.clone() {
                                    ui.horizontal(|ui| {
                                        let close_btn_w = 114.0_f32;
                                        let banner_w = (ui.available_width() - close_btn_w - 8.0_f32).max(80.0_f32);
                                        let fmt_tag = match m.format {
                                            ArchiveFormat::Oxz => "OXZ (Zstd/LZMA2 + BLAKE3)",
                                            ArchiveFormat::Zip => "Standard ZIP",
                                            ArchiveFormat::SevenZ => "Standard 7-Zip",
                                            ArchiveFormat::Rar => "RAR (Extract/Test Only)",
                                            ArchiveFormat::Tar => "POSIX TAR",
                                            ArchiveFormat::TarGz => "TAR.GZ (Gzip)",
                                            ArchiveFormat::TarXz => "TAR.XZ (XZ)",
                                            ArchiveFormat::TarZst => "TAR.ZST (Zstandard)",
                                        };
                                        let banner_text = format!(
                                            "[{}] {}  |  Volumes: {}  |  Recovery: {}  |  {}{}",
                                            fmt_tag,
                                            m.base_archive_path.file_name().and_then(|s| s.to_str()).unwrap_or("Archive"),
                                            m.volume_paths.len(),
                                            format_bytes(m.recovery_bytes),
                                            if m.is_encrypted { "🔒 Encrypted" } else { "🔓 Unencrypted" },
                                            if m.is_sfx { "  |  ⚡ SFX Executable" } else { "" }
                                        );
                                        ui.add_sized(
                                            [banner_w, 20.0_f32],
                                            egui::Label::new(
                                                egui::RichText::new(&banner_text)
                                                    .color(pal.accent)
                                                    .size(11.5_f32),
                                            )
                                            .truncate(true),
                                        )
                                        .on_hover_text(&banner_text);
                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                            if ui.add_enabled(!is_busy, egui::Button::new("✖ Close Archive")).clicked() {
                                                self.close_current_archive();
                                            }
                                        });
                                    });
                                    ui.add_space(4.0_f32);
                                    let checked_arc = self.checked_archive_files.len();
                                    let total_arc = m.files.len();
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(egui::RichText::new("Extract To:").color(pal.text_muted).size(11.5_f32));
                                        ui.add(egui::TextEdit::singleline(&mut self.extract_dest_str).desired_width(210.0_f32));
                                        if ui.button("📁").on_hover_text("Choose extraction folder").clicked() {
                                            if let Some(dir) = pick_items_win32(true, false, "Select Destination Folder").into_iter().next() {
                                                self.extract_dest_str = dir.to_string_lossy().to_string();
                                            }
                                        }
                                        ui.separator();
                                        if ui
                                            .add_enabled(!is_busy && total_arc > 0, egui::Button::new("☑ Check All"))
                                            .clicked()
                                        {
                                            for f in &m.files {
                                                self.checked_archive_files.insert(f.rel_path.clone());
                                            }
                                        }
                                        if ui
                                            .add_enabled(!is_busy && checked_arc > 0, egui::Button::new("☐ Uncheck All"))
                                            .clicked()
                                        {
                                            self.checked_archive_files.clear();
                                        }
                                        if ui
                                            .add_enabled(!is_busy && !m.files.is_empty(), egui::Button::new("🔄 Invert"))
                                            .clicked()
                                        {
                                            let mut new_set = BTreeSet::new();
                                            for f in &m.files {
                                                if !self.checked_archive_files.contains(&f.rel_path) {
                                                    new_set.insert(f.rel_path.clone());
                                                }
                                            }
                                            self.checked_archive_files = new_set;
                                        }
                                        if !self.search_filter.is_empty() {
                                            if ui
                                                .add_enabled(!is_busy, egui::Button::new("🎯 Check Filtered"))
                                                .clicked()
                                            {
                                                let q = self.search_filter.to_lowercase();
                                                for f in &m.files {
                                                    if f.rel_path.to_lowercase().contains(&q) {
                                                        self.checked_archive_files.insert(f.rel_path.clone());
                                                    }
                                                }
                                            }
                                        }
                                        let extract_label = if checked_arc == 0 {
                                            "📤 Select Files to Extract".to_string()
                                        } else if checked_arc == total_arc {
                                            format!("📤 Extract All ({})", checked_arc)
                                        } else {
                                            format!("📤 Extract Checked ({}/{})", checked_arc, total_arc)
                                        };
                                        if ui.add_enabled(!is_busy && checked_arc > 0, egui::Button::new(extract_label)).clicked() {
                                            self.reset_telemetry_for_run();
                                            let tx = self.tx.clone();
                                            let telem = Arc::clone(&self.telem);
                                            let arc = m.base_archive_path.clone();
                                            let dest = PathBuf::from(&self.extract_dest_str);
                                            let sel = Some(self.checked_archive_files.clone());
                                            let pwd = if self.password_str.is_empty() { None } else { Some(self.password_str.clone()) };
                                            let busy = Arc::clone(&self.busy);
                                            busy.store(true, Ordering::Release);
                                            thread::spawn(move || {
                                                if let Err(e) = extract_archive_pipeline(&arc, &dest, sel.as_ref(), false, pwd.as_deref(), &telem, &tx) {
                                                    let _ = tx.send(WorkerEvent::Error(e.to_string()));
                                                }
                                                busy.store(false, Ordering::Release);
                                            });
                                        }
                                    });
                                    ui.add_space(4.0_f32);
                                    let all_arc_checked = total_arc > 0 && checked_arc == total_arc;
                                    let mut master_checked = all_arc_checked;
                                    let master_indeterminate = checked_arc > 0 && checked_arc < total_arc;
                                    egui::Frame::none().fill(pal.card).inner_margin(5.0_f32).show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            let cb = egui::Checkbox::without_text(&mut master_checked).indeterminate(master_indeterminate);
                                            if ui.add_enabled(!is_busy && total_arc > 0, cb).clicked() {
                                                if !all_arc_checked {
                                                    for f in &m.files {
                                                        self.checked_archive_files.insert(f.rel_path.clone());
                                                    }
                                                } else {
                                                    self.checked_archive_files.clear();
                                                }
                                            }
                                            let right_col_w = 190.0_f32;
                                            let left_hdr_w = (ui.available_width() - right_col_w - 8.0_f32).max(60.0_f32);
                                            ui.add_sized(
                                                [left_hdr_w, 18.0_f32],
                                                egui::Label::new(
                                                    egui::RichText::new("Extract   Archived File Path")
                                                        .strong()
                                                        .color(pal.text_muted)
                                                        .size(11.5_f32),
                                                )
                                                .truncate(true),
                                            );
                                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                ui.add_sized(
                                                    [right_col_w, 18.0_f32],
                                                    egui::Label::new(
                                                        egui::RichText::new("Original Size / Integrity Hash")
                                                            .strong()
                                                            .color(pal.text_muted)
                                                            .size(11.5_f32),
                                                    )
                                                    .truncate(true),
                                                );
                                            });
                                        });
                                    });
                                                                    // Navigation & View Mode Ribbon
                                ui.horizontal(|ui| {
                                    if ui.selectable_label(self.archive_tree_mode, "📁 Folder Tree").clicked() {
                                        self.archive_tree_mode = true;
                                    }
                                    if ui.selectable_label(!self.archive_tree_mode, "📄 Flat List").clicked() {
                                        self.archive_tree_mode = false;
                                    }
                                    ui.separator();
                                    if self.archive_tree_mode {
                                        let root_active = self.current_folder_path.is_empty();
                                        if ui.selectable_label(root_active, "🏠 [Root]").clicked() {
                                            self.current_folder_path.clear();
                                        }
                                        let mut accumulated = String::new();
                                        let segs: Vec<String> = self.current_folder_path.split('/').filter(|s| !s.is_empty()).map(String::from).collect();
                                        let mut nav_target: Option<String> = None;
                                        for seg in &segs {
                                            accumulated.push_str(seg);
                                            accumulated.push('/');
                                            ui.label(">");
                                            let target_p = accumulated.clone();
                                            if ui.selectable_label(self.current_folder_path == target_p, seg).clicked() {
                                                nav_target = Some(target_p);
                                            }
                                        }
                                        if let Some(target) = nav_target {
                                            self.current_folder_path = target;
                                        }
                                    } else {
                                        ui.label(egui::RichText::new("Showing all files in archive").color(pal.text_muted).size(11.5_f32));
                                    }
                                });
                                ui.add_space(2.0_f32);

                                let filter_lc = self.search_filter.to_lowercase();
                                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                                    let mut toggle_range: Option<(usize, usize, bool)> = None;

                                    if self.archive_tree_mode && filter_lc.is_empty() {
                                        // HIERARCHICAL FOLDER TREE VIEW
                                        let cur_p = self.current_folder_path.clone();
                                        if !cur_p.is_empty() {
                                            // Parent Directory Up Navigation
                                            egui::Frame::none()
                                                .fill(egui::Color32::TRANSPARENT)
                                                .rounding(3.0_f32)
                                                .inner_margin(egui::Margin::symmetric(5.0_f32, 3.0_f32))
                                                .show(ui, |ui| {
                                                    ui.horizontal(|ui| {
                                                        ui.add_space(20.0_f32);
                                                        let up_btn = ui.add(egui::Label::new("📁 .. [Up One Level]").sense(egui::Sense::click()));
                                                        if up_btn.clicked() {
                                                            let trimmed = cur_p.trim_end_matches('/');
                                                            if let Some(pos) = trimmed.rfind('/') {
                                                                self.current_folder_path = format!("{}/", &trimmed[..pos]);
                                                            } else {
                                                                self.current_folder_path.clear();
                                                            }
                                                        }
                                                    });
                                                });
                                        }

                                        // Collect direct subdirectories
                                        let mut subdirs = BTreeSet::new();
                                        for f in &m.files {
                                            if f.rel_path.starts_with(&cur_p) {
                                                let rem = &f.rel_path[cur_p.len()..];
                                                if let Some(slash_idx) = rem.find('/') {
                                                    subdirs.insert(rem[..=slash_idx].to_string());
                                                }
                                            }
                                        }

                                        for sub in subdirs {
                                            let folder_full = format!("{}{}", cur_p, sub);
                                            let sub_files: Vec<&FileEntry> = m.files.iter().filter(|f| f.rel_path.starts_with(&folder_full)).collect();
                                            let sub_count = sub_files.len();
                                            let sub_size: u64 = sub_files.iter().map(|f| f.uncompressed_size).sum();
                                            let all_sub_checked = sub_files.iter().all(|f| self.checked_archive_files.contains(&f.rel_path));
                                            let any_sub_checked = sub_files.iter().any(|f| self.checked_archive_files.contains(&f.rel_path));
                                            let mut cb_state = all_sub_checked;

                                            egui::Frame::none()
                                                .fill(if all_sub_checked { pal.selected_bg } else { egui::Color32::TRANSPARENT })
                                                .rounding(3.0_f32)
                                                .inner_margin(egui::Margin::symmetric(5.0_f32, 3.0_f32))
                                                .show(ui, |ui| {
                                                    ui.horizontal(|ui| {
                                                        let cb_resp = ui.add_enabled(!is_busy, egui::Checkbox::without_text(&mut cb_state).indeterminate(!all_sub_checked && any_sub_checked));
                                                        let right_col_w = 190.0_f32;
                                                        let path_col_w = (ui.available_width() - right_col_w - 8.0_f32).max(60.0_f32);
                                                        let lbl_resp = ui.add_sized(
                                                            [path_col_w, 18.0_f32],
                                                            egui::Label::new(egui::RichText::new(format!("📁 {}", sub)).strong()).sense(egui::Sense::click()),
                                                        );
                                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                            ui.add_sized(
                                                                [right_col_w, 18.0_f32],
                                                                egui::Label::new(
                                                                    egui::RichText::new(format!("{} ({} items)", format_bytes(sub_size), sub_count))
                                                                        .color(pal.text_muted)
                                                                        .size(11.5_f32),
                                                                )
                                                                .truncate(true),
                                                            );
                                                        });
                                                        if !is_busy && cb_resp.clicked() {
                                                            for sf in sub_files {
                                                                if cb_state {
                                                                    self.checked_archive_files.insert(sf.rel_path.clone());
                                                                } else {
                                                                    self.checked_archive_files.remove(&sf.rel_path);
                                                                }
                                                            }
                                                        } else if !is_busy && lbl_resp.clicked() {
                                                            self.current_folder_path = folder_full;
                                                        }
                                                    });
                                                });
                                        }

                                        // Render direct files in current folder
                                        for (idx, f) in m.files.iter().enumerate() {
                                            if !f.rel_path.starts_with(&cur_p) {
                                                continue;
                                            }
                                            let rem = &f.rel_path[cur_p.len()..];
                                            if rem.contains('/') {
                                                continue; // belongs to a subdirectory
                                            }
                                            let is_checked = self.checked_archive_files.contains(&f.rel_path);
                                            let row_bg = if is_checked {
                                                pal.selected_bg
                                            } else {
                                                egui::Color32::TRANSPARENT
                                            };
                                            let digest_str = file_digest_label(m.format, f);
                                            egui::Frame::none()
                                                .fill(row_bg)
                                                .rounding(3.0_f32)
                                                .inner_margin(egui::Margin::symmetric(5.0_f32, 3.0_f32))
                                                .show(ui, |ui| {
                                                    ui.horizontal(|ui| {
                                                        let mut checked = is_checked;
                                                        let cb_resp = ui.add_enabled(!is_busy, egui::Checkbox::without_text(&mut checked));
                                                        let right_col_w = 190.0_f32;
                                                        let path_col_w = (ui.available_width() - right_col_w - 8.0_f32).max(60.0_f32);
                                                        let lbl_resp = ui.add_sized(
                                                            [path_col_w, 18.0_f32],
                                                            egui::Label::new(format!("📄 {}", rem))
                                                                .truncate(true)
                                                                .sense(egui::Sense::click()),
                                                        );
                                                        lbl_resp.clone().on_hover_text(&f.rel_path);
                                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                            ui.add_sized(
                                                                [right_col_w, 18.0_f32],
                                                                egui::Label::new(
                                                                    egui::RichText::new(format!(
                                                                        "{}  ({})",
                                                                        format_bytes(f.uncompressed_size),
                                                                        digest_str
                                                                    ))
                                                                    .color(pal.text_muted)
                                                                    .size(11.5_f32),
                                                                )
                                                                .truncate(true),
                                                            );
                                                        });
                                                        if !is_busy && (cb_resp.clicked() || lbl_resp.clicked()) {
                                                            let target_state = if cb_resp.clicked() { checked } else { !is_checked };
                                                            if target_state {
                                                                self.checked_archive_files.insert(f.rel_path.clone());
                                                            } else {
                                                                self.checked_archive_files.remove(&f.rel_path);
                                                            }
                                                            self.archive_anchor_idx = Some(idx);
                                                        }
                                                    });
                                                });
                                        }
                                    } else {
                                        // FLAT LIST SEARCHABLE VIEW
                                        for (idx, f) in m.files.iter().enumerate() {
                                            if !filter_lc.is_empty() && !f.rel_path.to_lowercase().contains(&filter_lc) {
                                                continue;
                                            }
                                            let is_checked = self.checked_archive_files.contains(&f.rel_path);
                                            let row_bg = if is_checked {
                                                pal.selected_bg
                                            } else {
                                                egui::Color32::TRANSPARENT
                                            };
                                            let digest_str = file_digest_label(m.format, f);
                                            egui::Frame::none()
                                                .fill(row_bg)
                                                .rounding(3.0_f32)
                                                .inner_margin(egui::Margin::symmetric(5.0_f32, 3.0_f32))
                                                .show(ui, |ui| {
                                                    ui.horizontal(|ui| {
                                                        let mut checked = is_checked;
                                                        let cb_resp = ui.add_enabled(!is_busy, egui::Checkbox::without_text(&mut checked));
                                                        let right_col_w = 190.0_f32;
                                                        let path_col_w = (ui.available_width() - right_col_w - 8.0_f32).max(60.0_f32);
                                                        let lbl_resp = ui.add_sized(
                                                            [path_col_w, 18.0_f32],
                                                            egui::Label::new(format!("📄 {}", f.rel_path))
                                                                .truncate(true)
                                                                .sense(egui::Sense::click()),
                                                        );
                                                        lbl_resp.clone().on_hover_text(&f.rel_path);
                                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                                            ui.add_sized(
                                                                [right_col_w, 18.0_f32],
                                                                egui::Label::new(
                                                                    egui::RichText::new(format!(
                                                                        "{}  ({})",
                                                                        format_bytes(f.uncompressed_size),
                                                                        digest_str
                                                                    ))
                                                                    .color(pal.text_muted)
                                                                    .size(11.5_f32),
                                                                )
                                                                .truncate(true),
                                                            );
                                                        });
                                                        if !is_busy && (cb_resp.clicked() || lbl_resp.clicked()) {
                                                            let target_state = if cb_resp.clicked() { checked } else { !is_checked };
                                                            if shift_held {
                                                                if let Some(anchor) = self.archive_anchor_idx {
                                                                    toggle_range = Some((anchor.min(idx), anchor.max(idx), target_state));
                                                                } else if target_state {
                                                                    self.checked_archive_files.insert(f.rel_path.clone());
                                                                } else {
                                                                    self.checked_archive_files.remove(&f.rel_path);
                                                                }
                                                            } else if target_state {
                                                                self.checked_archive_files.insert(f.rel_path.clone());
                                                            } else {
                                                                self.checked_archive_files.remove(&f.rel_path);
                                                            }
                                                            self.archive_anchor_idx = Some(idx);
                                                        }
                                                    });
                                                });
                                        }
                                        if let Some((lo, hi, state)) = toggle_range {
                                            for entry in &m.files[lo..=hi] {
                                                if state {
                                                    self.checked_archive_files.insert(entry.rel_path.clone());
                                                } else {
                                                    self.checked_archive_files.remove(&entry.rel_path);
                                                }
                                            }
                                        }
                                    }
                                });
                                } else {
                                    ui.add_space(32.0_f32);
                                    ui.vertical_centered(|ui| {
                                        ui.label(
                                            egui::RichText::new("No archive is currently open.")
                                                .size(14.0_f32)
                                                .strong()
                                                .color(pal.text_muted),
                                        );
                                        ui.add_space(4.0_f32);
                                        ui.label(
                            egui::RichText::new("Click 'Open Archive...' or drag & drop an .oxz / .zip / .7z / .rar / .001 / .exe file here.")
                                                .size(12.0_f32)
                                                .color(pal.text_muted),
                                        );
                                    });
                                }
                            }
                        }
                    });
            });

        if let Some(locked_path) = self.pending_unlock_path.clone() {
            egui::Window::new("🔒 Encrypted Archive — Password Required")
                .collapsible(false)
                .resizable(false)
                .default_width(380.0_f32)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0_f32, 0.0_f32))
                .show(ctx, |ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "Archive '{}' is password-protected.",
                            locked_path.file_name().and_then(|s| s.to_str()).unwrap_or("Archive")
                        ))
                        .strong(),
                    );
                    if let Some(ref err_msg) = self.unlock_error_msg {
                        ui.add_space(4.0_f32);
                        ui.label(egui::RichText::new(err_msg).color(pal.danger).size(11.5_f32));
                    }
                    ui.add_space(6.0_f32);
                    ui.horizontal(|ui| {
                        ui.label("Password:");
                        let resp = ui.add(
                            egui::TextEdit::singleline(&mut self.password_str)
                                .password(!self.show_password_plain)
                                .hint_text("Enter archive password...")
                                .desired_width(210.0_f32),
                        );
                        if ui
                            .button(if self.show_password_plain { "🙈" } else { "👁" })
                            .on_hover_text("Show / hide password")
                            .clicked()
                        {
                            self.show_password_plain = !self.show_password_plain;
                        }
                        if self.unlock_focus_pending {
                            resp.request_focus();
                            self.unlock_focus_pending = false;
                        }
                        if (resp.has_focus() || resp.lost_focus()) && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            self.open_archive_from_path(locked_path.clone(), true);
                        }
                    });
                    ui.add_space(8.0_f32);
                    ui.horizontal(|ui| {
                        let can_unlock = !self.password_str.is_empty();
                        if ui.add_enabled(can_unlock, egui::Button::new("🔓 Unlock & Open")).clicked() {
                            self.open_archive_from_path(locked_path, true);
                        }
                        if ui.button("Cancel").clicked() {
                            self.pending_unlock_path = None;
                            self.unlock_focus_pending = false;
                            self.clear_password_state();
                        }
                    });
                });
        }

        if self.show_help_modal {
            egui::Window::new("Help — Oxide Archive")
                .collapsible(false)
                .resizable(false)
                .default_width(650.0_f32)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0_f32, 0.0_f32))
                .show(ctx, |ui| {
                    egui::ScrollArea::vertical().max_height(540.0_f32).show(ui, |ui| {
                        ui.label(
                            egui::RichText::new(format!("{} v{} — Quick Help", APP_NAME, APP_VERSION))
                                .strong()
                                .size(16.0_f32)
                                .color(pal.accent),
                        );
                        ui.add_space(6.0_f32);

                        ui.label(egui::RichText::new("Quick Start").strong().size(13.0_f32));
                        ui.label("1. Pack: open the Files to Compress tab, add files or folders, choose a format, compression preset and optional password, then click PACK.");
                        ui.label("2. Open: click Open Archive, drag & drop an archive, or pass a path on the command line.");
                        ui.label("3. Extract: select the files you want (or use Check All), choose a destination, and click Extract.");
                        ui.label("4. Verify: use Test Integrity to validate hashes/CRCs without writing files.");
                        ui.add_space(8.0_f32);

                        ui.label(egui::RichText::new("Format Support").strong().size(13.0_f32));
                        ui.label("• .oxz — Native high-integrity format: Zstd/LZMA2 solid compression, BCJ/Delta filters, BLAKE3 hashes, ChaCha20-BLAKE3 authenticated encryption, volume splitting/SFX, and Cauchy GF(2^8) Reed-Solomon recovery.");
                        ui.label("• .zip — Standard ZIP64 read/write with Deflate or Store compression and AES-256 encryption.");
                        ui.label("• .7z — Standard 7-Zip read/write with LZMA2 and AES-256 encryption.");
                        ui.label("• .rar — Read-only support: list, test and extract RAR archives with the built-in UnRAR library. RAR creation is intentionally not supported.");
                        ui.label("• .tar / .tar.gz / .tar.xz / .tar.zst — Portable POSIX TAR archives with optional gzip, XZ, or Zstandard compression.");
                        ui.add_space(8.0_f32);

                        ui.label(egui::RichText::new("Integrity & Security").strong().size(13.0_f32));
                        ui.label("• Files are verified with BLAKE3 (OXZ, ZIP) or CRC (7z/RAR listing) integrity checks.");
                        ui.label("• Extraction is protected against absolute paths, parent-directory traversal, Windows device names and alternate data streams.");
                        ui.label("• Password buffers are wiped after operations; encrypted archives use ChaCha20-BLAKE3 (OXZ) or AES-256 (ZIP/7z).");
                        ui.add_space(8.0_f32);

                        ui.label(egui::RichText::new("Keyboard & Mouse").strong().size(13.0_f32));
                        ui.label("• Ctrl+O (Cmd+O) — Open Archive    • Ctrl+A (Cmd+A) — Check all items");
                        ui.label("• Esc — Close dialogs    • Drag & drop files/folders onto the window to stage them");
                        ui.label("• Shift-click a checkbox — Select a range of items");
                        ui.add_space(8.0_f32);

                        ui.label(egui::RichText::new("Command Line").strong().size(13.0_f32));
                        ui.label("oxide-archive a <archive> <inputs...>   Pack files");
                        ui.label("oxide-archive x <archive> -o=<folder>   Extract");
                        ui.label("oxide-archive l <archive>               List contents");
                        ui.label("oxide-archive t <archive>               Test integrity");
                        ui.label("oxide-archive r <archive>               Repair a damaged .oxz");
                        ui.label("oxide-archive --help                    Full CLI reference");
                        ui.add_space(6.0_f32);

                        ui.label(
                            egui::RichText::new(format!(
                                "RAR support uses the UnRAR library under RARLAB's UnRAR license. See THIRD_PARTY_NOTICES.md.",
                            ))
                            .color(pal.text_muted)
                            .size(10.5_f32),
                        );
                    });
                    ui.add_space(8.0_f32);
                    ui.horizontal(|ui| {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button("Close").clicked() {
                                self.show_help_modal = false;
                            }
                        });
                    });
                });
        }

        if self.show_about_modal {
            egui::Window::new("About Oxide Archive")
                .collapsible(false)
                .resizable(false)
                .default_width(480.0_f32)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0_f32, 0.0_f32))
                .show(ctx, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.label(
                            egui::RichText::new(APP_NAME)
                                .strong()
                                .size(24.0_f32)
                                .color(pal.accent),
                        );
                        ui.label(
                            egui::RichText::new(format!("Version {}", APP_VERSION))
                                .color(pal.text_muted)
                                .size(12.0_f32),
                        );
                        ui.add_space(6.0_f32);
                        ui.label(
                            egui::RichText::new("Multi-Format Archive Manager & Self-Healing Backup Engine")
                                .strong()
                                .size(13.0_f32),
                        );
                    });
                    ui.add_space(12.0_f32);
                    egui::Frame::none()
                        .fill(pal.card)
                        .rounding(5.0_f32)
                        .stroke(egui::Stroke::new(1.0_f32, pal.border))
                        .inner_margin(12.0_f32)
                        .show(ui, |ui| {
                            ui.label(egui::RichText::new(format!("Author: {}", APP_AUTHOR)).strong());
                            ui.label(format!("License: {}", APP_LICENSE));
                            ui.label(APP_COPYRIGHT);
                            ui.label("Built with Rust, egui/eframe, BLAKE3, Zstandard, LZMA2, ZIP and 7-Zip.");
                        });
                    ui.add_space(8.0_f32);
                    ui.label(
                        egui::RichText::new("RAR support is read-only and uses the statically linked UnRAR library. Third-party license details are in THIRD_PARTY_NOTICES.md.")
                            .color(pal.text_muted)
                            .size(11.0_f32),
                    );
                    ui.add_space(10.0_f32);
                    ui.horizontal(|ui| {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button("Close").clicked() {
                                self.show_about_modal = false;
                            }
                        });
                    });
                });
        }
    }
}

// ============================================================================
// 10. CUSTOM PAINTER WIDGETS (STAT CARDS, PROGRESS BAR & THROUGHPUT SPARKLINE)
// ============================================================================

fn draw_stat_card(
    ui: &mut egui::Ui,
    pal: &UiPalette,
    card_width: f32,
    title: &str,
    primary: &str,
    sub: &str,
    accent: egui::Color32,
) {
    egui::Frame::none()
        .fill(pal.card)
        .rounding(5.0_f32)
        .stroke(egui::Stroke::new(1.0_f32, pal.border))
        .inner_margin(egui::Margin::symmetric(10.0_f32, 6.0_f32))
        .show(ui, |ui| {
            ui.set_width((card_width - 22.0_f32).max(120.0_f32));
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0_f32;
                ui.label(egui::RichText::new(title).strong().color(pal.text_muted).size(10.0_f32));
                ui.add(egui::Label::new(egui::RichText::new(primary).strong().color(accent).size(14.5_f32)).truncate(true));
                ui.add(egui::Label::new(egui::RichText::new(sub).color(pal.text_muted).size(11.0_f32)).truncate(true));
            });
        });
}

fn draw_clean_progress_bar(ui: &mut egui::Ui, pal: &UiPalette, fraction: f32, stage_label: &str) {
    let desired = egui::vec2(ui.available_width(), 20.0_f32);
    let (rect, _) = ui.allocate_exact_size(desired, egui::Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    let painter = ui.painter();
    painter.rect(rect, 4.0_f32, pal.card, egui::Stroke::new(1.0_f32, pal.border));
    let clamped = fraction.clamp(0.0_f32, 1.0_f32);
    if clamped > 0.0_f32 {
        let fill_rect = egui::Rect::from_min_size(rect.min, egui::vec2(rect.width() * clamped, rect.height()));
        painter.rect_filled(fill_rect, 4.0_f32, pal.accent);
    }
    let text_clr = if clamped > 0.45_f32 { pal.accent_text } else { pal.text_primary };
    painter.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        format!("{}  —  {:.1}%", stage_label, clamped * 100.0_f32),
        egui::FontId::proportional(11.5_f32),
        text_clr,
    );
}

fn draw_throughput_sparkline(
    ui: &mut egui::Ui,
    pal: &UiPalette,
    samples: &VecDeque<f32>,
    max_scale: f32,
    height: f32,
) {
    let desired = egui::vec2(ui.available_width(), height);
    let (rect, _) = ui.allocate_exact_size(desired, egui::Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    let painter = ui.painter();
    painter.rect(rect, 4.0_f32, pal.card, egui::Stroke::new(1.0_f32, pal.border));
    let mid_y = rect.center().y;
    painter.line_segment(
        [egui::pos2(rect.left() + 4.0_f32, mid_y), egui::pos2(rect.right() - 4.0_f32, mid_y)],
        egui::Stroke::new(1.0_f32, pal.border),
    );
    if samples.len() >= 2 {
        let inner = rect.shrink2(egui::vec2(6.0_f32, 6.0_f32));
        let step_x = inner.width() / (samples.len() - 1) as f32;
        let mut points = Vec::with_capacity(samples.len());
        for (i, &val) in samples.iter().enumerate() {
            let norm = (val / max_scale).clamp(0.0_f32, 1.0_f32);
            let x = inner.left() + i as f32 * step_x;
            let y = inner.bottom() - norm * inner.height();
            points.push(egui::pos2(x, y));
        }
        painter.add(egui::Shape::line(points, egui::Stroke::new(1.75_f32, pal.accent)));
    }
    painter.text(
        egui::pos2(rect.left() + 8.0_f32, rect.top() + 5.0_f32),
        egui::Align2::LEFT_TOP,
        format!("LIVE THROUGHPUT GRAPH (Scale: 0 – {:.0} MB/s)", max_scale),
        egui::FontId::proportional(10.0_f32),
        pal.text_muted,
    );
}

fn setup_cleartype(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    if let Ok(segoe) = fs::read("C:\\Windows\\Fonts\\segoeui.ttf") {
        fonts.font_data.insert("segoe_ui".into(), egui::FontData::from_owned(segoe));
        if let Some(prop) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
            prop.insert(0, "segoe_ui".into());
        }
    }
    if let Ok(consola) = fs::read("C:\\Windows\\Fonts\\consola.ttf") {
        fonts.font_data.insert("consola".into(), egui::FontData::from_owned(consola));
        if let Some(mono) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
            mono.insert(0, "consola".into());
        }
    }
    ctx.set_fonts(fonts);
}


// ============================================================================
// 11. HEADLESS CLI SUBSYSTEM & WINDOWS EXPLORER SHELL INTEGRATION
// ============================================================================

#[cfg(windows)]
fn register_windows_shell_context_menu() -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    let exe = env::current_exe()?;
    let exe_str = exe.to_string_lossy();

    extern "system" {
        fn RegCreateKeyExW(
            hKey: isize,
            lpSubKey: *const u16,
            Reserved: u32,
            lpClass: *mut u16,
            dwOptions: u32,
            samDesired: u32,
            lpSecurityAttributes: *const c_void,
            phkResult: *mut isize,
            lpdwDisposition: *mut u32,
        ) -> i32;
        fn RegSetValueExW(
            hKey: isize,
            lpValueName: *const u16,
            Reserved: u32,
            dwType: u32,
            lpData: *const u8,
            cbData: u32,
        ) -> i32;
        fn RegCloseKey(hKey: isize) -> i32;
    }
    const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
    const KEY_WRITE: u32 = 0x20006;
    const REG_SZ: u32 = 1;

    let set_val = |sub: &str, val_name: Option<&str>, val_str: &str| -> io::Result<()> {
        let sub_w: Vec<u16> = OsStr::new(sub).encode_wide().chain(std::iter::once(0)).collect();
        let mut hk = 0isize;
        let mut disp = 0u32;
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                sub_w.as_ptr(),
                0,
                null_mut(),
                0,
                KEY_WRITE,
                null(),
                &mut hk,
                &mut disp,
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status));
        }
        let data_w: Vec<u16> = OsStr::new(val_str).encode_wide().chain(std::iter::once(0)).collect();
        let name_w: Vec<u16> = val_name
            .map(|n| OsStr::new(n).encode_wide().chain(std::iter::once(0)).collect())
            .unwrap_or_else(Vec::new);
        let name_ptr = if val_name.is_some() { name_w.as_ptr() } else { null() };
        let byte_len = (data_w.len() * 2) as u32;
        let set_status = unsafe {
            RegSetValueExW(
                hk,
                name_ptr,
                0,
                REG_SZ,
                data_w.as_ptr() as *const u8,
                byte_len,
            )
        };
        unsafe { RegCloseKey(hk); }
        if set_status != 0 {
            Err(io::Error::from_raw_os_error(set_status))
        } else {
            Ok(())
        }
    };

    // 1. All files (*) right-click -> "Add to Oxide Archive (.oxz)"
    set_val("Software\\Classes\\*\\shell\\OxideArchive.Pack", None, "Add to Oxide Archive (.oxz)")?;
    set_val("Software\\Classes\\*\\shell\\OxideArchive.Pack", Some("Icon"), &format!("\"{}\"", exe_str))?;
    set_val("Software\\Classes\\*\\shell\\OxideArchive.Pack\\command", None, &format!("\"{}\" a \"%1.oxz\" \"%1\"", exe_str))?;

    // 2. Directory right-click -> "Add to Oxide Archive (.oxz)"
    set_val("Software\\Classes\\Directory\\shell\\OxideArchive.Pack", None, "Add to Oxide Archive (.oxz)")?;
    set_val("Software\\Classes\\Directory\\shell\\OxideArchive.Pack", Some("Icon"), &format!("\"{}\"", exe_str))?;
    set_val("Software\\Classes\\Directory\\shell\\OxideArchive.Pack\\command", None, &format!("\"{}\" a \"%1.oxz\" \"%1\"", exe_str))?;

    // 3. .oxz file association
    set_val("Software\\Classes\\.oxz", None, "OxideArchive.Container")?;
    set_val("Software\\Classes\\OxideArchive.Container", None, "Oxide Archive Container")?;
    set_val("Software\\Classes\\OxideArchive.Container\\DefaultIcon", None, &format!("\"{}\",0", exe_str))?;
    set_val("Software\\Classes\\OxideArchive.Container\\shell\\open", None, "Open in Oxide Archive")?;
    set_val("Software\\Classes\\OxideArchive.Container\\shell\\open\\command", None, &format!("\"{}\" \"%1\"", exe_str))?;
    set_val("Software\\Classes\\OxideArchive.Container\\shell\\ExtractHere", None, "Extract Here")?;
    set_val("Software\\Classes\\OxideArchive.Container\\shell\\ExtractHere\\command", None, &format!("\"{}\" x \"%1\"", exe_str))?;
    set_val("Software\\Classes\\OxideArchive.Container\\shell\\ExtractTo", None, "Extract to subfolder")?;
    set_val("Software\\Classes\\OxideArchive.Container\\shell\\ExtractTo\\command", None, &format!("\"{}\" x \"%1\" -o=\"%1_extracted\"", exe_str))?;

    // 4. SystemFileAssociations for .zip and .7z
    set_val("Software\\Classes\\SystemFileAssociations\\.zip\\shell\\OxideArchive.Open", None, "Open in Oxide Archive")?;
    set_val("Software\\Classes\\SystemFileAssociations\\.zip\\shell\\OxideArchive.Open\\command", None, &format!("\"{}\" \"%1\"", exe_str))?;
    set_val("Software\\Classes\\SystemFileAssociations\\.7z\\shell\\OxideArchive.Open", None, "Open in Oxide Archive")?;
    set_val("Software\\Classes\\SystemFileAssociations\\.7z\\shell\\OxideArchive.Open\\command", None, &format!("\"{}\" \"%1\"", exe_str))?;

    Ok(())
}

#[cfg(not(windows))]
fn register_windows_shell_context_menu() -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "Windows Explorer context menu integration is exclusive to Windows."))
}

#[cfg(windows)]
fn unregister_windows_shell_context_menu() -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    extern "system" {
        fn RegDeleteTreeW(hKey: isize, lpSubKey: *const u16) -> i32;
    }
    const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
    let del = |sub: &str| {
        let sub_w: Vec<u16> = OsStr::new(sub).encode_wide().chain(std::iter::once(0)).collect();
        unsafe {
            RegDeleteTreeW(HKEY_CURRENT_USER, sub_w.as_ptr());
        }
    };
    del("Software\\Classes\\*\\shell\\OxideArchive.Pack");
    del("Software\\Classes\\Directory\\shell\\OxideArchive.Pack");
    del("Software\\Classes\\.oxz");
    del("Software\\Classes\\OxideArchive.Container");
    del("Software\\Classes\\SystemFileAssociations\\.zip\\shell\\OxideArchive.Open");
    del("Software\\Classes\\SystemFileAssociations\\.7z\\shell\\OxideArchive.Open");
    Ok(())
}

#[cfg(not(windows))]
fn unregister_windows_shell_context_menu() -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "Windows Explorer context menu integration is exclusive to Windows."))
}

fn print_cli_help() {
    println!(r#"OXIDE ARCHIVE v{APP_VERSION} — Multi-Format Archive Manager & Self-Healing Backup Engine
Author: {APP_AUTHOR}
License: {APP_LICENSE}

Usage:
  oxide-archive <command> [options] <archive> [inputs/filters...]

Commands:
  a   Add files/folders to a new archive (compress)
  x   Extract files (optionally filtered by archived paths)
  l   List archive contents and metadata
  t   Test archive integrity
  r   Repair a damaged .oxz archive with Reed-Solomon recovery

Formats:
  .oxz  Read/write/repair — native high-integrity container
  .zip  Read/write — standard ZIP64 with optional AES-256 encryption
  .7z   Read/write — standard 7-Zip with optional AES-256 encryption
  .tar  Read/write — uncompressed POSIX TAR
  .tar.gz / .tgz    Read/write — Gzip-compressed TAR
  .tar.xz / .txz    Read/write — XZ-compressed TAR
  .tar.zst / .tzst  Read/write — Zstandard-compressed TAR
  .rar  Read/list/test/extract only — built-in UnRAR library

Shell Integration:
  --install-context-menu    Register Windows Explorer right-click context menu (HKCU)
  --uninstall-context-menu  Remove Windows Explorer context menu entries

Compression Options (a):
  -p=<password>             Encrypt archive (ChaCha20-BLAKE3 for .oxz / AES-256 for .zip and .7z)
  -m=<preset>               Preset: store | fast | balanced | ultra (default: ultra)
  -f=<format>               Format: oxz | zip | 7z | tar | tar.gz | tar.xz | tar.zst
                            (aliases: tgz | txz | tzst; .rar is read-only)
  -s=<split>                Split volumes: 100m | 700m | 4g | sfx (default: single)
  -r=<percentage>           Reed-Solomon recovery parity: 0 | 3 | 5 | 10 (default: 5 for .oxz)
  Note: TAR formats do not support encryption; -p is ignored.

Extraction Options (x, t, l, r):
  -o=<folder>               Output directory for extraction
  -p=<password>             Password for decryption
  Extra positional arguments after the archive are archived-path filters, e.g.:
    oxide-archive x backup.oxz docs/readme.md -o=.\output

RAR Archives (.rar):
  Read, list, test and extract RAR archives using the built-in UnRAR library.
  RAR creation is not supported.

Other:
  -h, --help                Show this help
  -v, --version             Show version information

Exit Codes:
  0  Success
  1  Error, cancellation, or integrity failure

Examples:
  oxide-archive a backup.oxz ./src ./assets -m=ultra -r=5 -p=SecretPass
  oxide-archive a release.zip ./dist -m=balanced -p=SecretPass
  oxide-archive a source.tar.gz ./src -m=balanced
  oxide-archive x backup.oxz -o=./output -p=SecretPass
  oxide-archive l backup.oxz
  oxide-archive t backup.oxz
  oxide-archive x backup.rar -o=./output -p=SecretPass
  oxide-archive r damaged.oxz
  oxide-archive --install-context-menu

More documentation: README.md
"#);
}

fn run_cli(args: &[String]) -> io::Result<()> {
    if args.len() < 2 {
        print_cli_help();
        return Ok(());
    }
    let verb = args[1].to_ascii_lowercase();
    match verb.as_str() {
        "-h" | "--help" | "help" => {
            print_cli_help();
            return Ok(());
        }
        "-v" | "--version" => {
            println!("Oxide Archive v{} (x86_64)", APP_VERSION);
            println!("Author: {}", APP_AUTHOR);
            println!("License: {}", APP_LICENSE);
            return Ok(());
        }
        "--install-context-menu" => {
            register_windows_shell_context_menu()?;
            println!("[Context Menu] Successfully registered Windows Explorer context menu in HKCU\\Software\\Classes.");
            println!("Right-clicking files and folders will now display 'Add to Oxide Archive (.oxz)'.");
            return Ok(());
        }
        "--uninstall-context-menu" => {
            unregister_windows_shell_context_menu()?;
            println!("[Context Menu] Successfully removed Oxide Archive context menu entries.");
            return Ok(());
        }
        "a" | "x" | "l" | "t" | "r" => {}
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Unknown command '{}'. Run 'oxide-archive --help' for usage.", verb),
            ));
        }
    }

    let _sleep_guard = if matches!(verb.as_str(), "a" | "x" | "t" | "r") {
        Some(SleepInhibitGuard::engage())
    } else {
        None
    };

    let mut password: Option<String> = None;
    let mut dest: Option<PathBuf> = None;
    let mut preset = CompressionPreset::UltraHybridRace;
    let mut format_override: Option<ArchiveFormat> = None;
    let mut split = VolumeSplitOption::SingleFile;
    let mut recovery = RecoveryRedundancy::Percent5;
    let mut positional = Vec::new();

    let mut i = 2usize;
    while i < args.len() {
        let arg = &args[i];
        if arg.starts_with("-p=") {
            password = Some(arg[3..].to_string());
        } else if arg == "-p" && i + 1 < args.len() {
            i += 1;
            password = Some(args[i].clone());
        } else if arg.starts_with("-o=") {
            dest = Some(PathBuf::from(&arg[3..]));
        } else if arg == "-o" && i + 1 < args.len() {
            i += 1;
            dest = Some(PathBuf::from(&args[i]));
        } else if arg.starts_with("-m=") || (arg == "-m" && i + 1 < args.len()) {
            let val = if let Some(v) = arg.strip_prefix("-m=") { v } else { i += 1; &args[i] };
            match val.to_ascii_lowercase().as_str() {
                "store" => preset = CompressionPreset::Store,
                "fast" => preset = CompressionPreset::FastZstd,
                "balanced" => preset = CompressionPreset::BalancedZstd,
                "ultra" => preset = CompressionPreset::UltraHybridRace,
                _ => eprintln!("Warning: unknown preset '{}', using ultra", val),
            }
        } else if arg.starts_with("-f=") || (arg == "-f" && i + 1 < args.len()) {
            let val = if let Some(v) = arg.strip_prefix("-f=") { v } else { i += 1; &args[i] };
            match val.to_ascii_lowercase().as_str() {
                "oxz" => format_override = Some(ArchiveFormat::Oxz),
                "zip" => format_override = Some(ArchiveFormat::Zip),
                "7z" => format_override = Some(ArchiveFormat::SevenZ),
                "rar" => format_override = Some(ArchiveFormat::Rar),
                "tar" => format_override = Some(ArchiveFormat::Tar),
                "tar.gz" | "tgz" => format_override = Some(ArchiveFormat::TarGz),
                "tar.xz" | "txz" => format_override = Some(ArchiveFormat::TarXz),
                "tar.zst" | "tzst" => format_override = Some(ArchiveFormat::TarZst),
                _ => eprintln!("Warning: unknown format '{}', auto-detecting", val),
            }
        } else if arg.starts_with("-s=") || (arg == "-s" && i + 1 < args.len()) {
            let val = if let Some(v) = arg.strip_prefix("-s=") { v } else { i += 1; &args[i] };
            match val.to_ascii_lowercase().as_str() {
                "100m" => split = VolumeSplitOption::Mb100,
                "700m" => split = VolumeSplitOption::Mb700,
                "4g" => split = VolumeSplitOption::Mb4096,
                "sfx" => split = VolumeSplitOption::SelfExtractingExe,
                _ => split = VolumeSplitOption::SingleFile,
            }
        } else if arg.starts_with("-r=") || (arg == "-r" && i + 1 < args.len()) {
            let val = if let Some(v) = arg.strip_prefix("-r=") { v } else { i += 1; &args[i] };
            match val.as_ref() {
                "0" => recovery = RecoveryRedundancy::None,
                "3" => recovery = RecoveryRedundancy::Percent3,
                "5" => recovery = RecoveryRedundancy::Percent5,
                "10" => recovery = RecoveryRedundancy::Percent10,
                _ => recovery = RecoveryRedundancy::Percent5,
            }
        } else if arg.starts_with('-') {
            eprintln!("Warning: unknown option '{}' ignored", arg);
        } else {
            positional.push(arg.clone());
        }
        i += 1;
    }

    if positional.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Missing archive path argument. Run 'oxide-archive --help' for usage.",
        ));
    }

    let archive_path = PathBuf::from(&positional[0]);

    let cli_res = match verb.as_str() {
        "l" => {
            println!("Reading archive manifest: {}...", archive_path.display());
            let m = read_archive_manifest(&archive_path, password.as_deref())?;
            let fmt_name = match m.format {
                ArchiveFormat::Oxz => "Native OXZ High-Integrity (Solid Zstd/LZMA2 + BLAKE3 + Cauchy RS)",
                ArchiveFormat::Zip => "Standard ZIP Archive",
                ArchiveFormat::SevenZ => "Standard 7-Zip Archive",
                ArchiveFormat::Rar => "RAR Archive (Extract/List/Test Only)",
                ArchiveFormat::Tar => "POSIX TAR Archive",
                ArchiveFormat::TarGz => "Gzip TAR Archive",
                ArchiveFormat::TarXz => "XZ TAR Archive",
                ArchiveFormat::TarZst => "Zstandard TAR Archive",
            };
            println!("--------------------------------------------------------------------------------");
            println!("Format:      {}", fmt_name);
            println!("Archive:     {}", archive_path.display());
            println!("Size:        {}", format_bytes(m.total_archive_bytes));
            if m.format == ArchiveFormat::Oxz {
                println!("Parity FEC:  {}", format_bytes(m.recovery_bytes));
                println!("Volumes:     {}", m.volume_paths.len());
            }
            println!("Encrypted:   {}", if m.is_encrypted { "Yes" } else { "No" });
            println!("Total Files: {}", m.files.len());
            println!("--------------------------------------------------------------------------------");
            println!("{:<20} {:>12}  {:<14}  {:<8} {}", "Modified Date", "Size", "Digest", "Mode/Attr", "File Path");
            println!("{:-<20} {:->12}  {:-<14}  {:-<8} {:-<24}", "", "", "", "", "");
            let mut total_uncompressed = 0u64;
            for f in &m.files {
                total_uncompressed += f.uncompressed_size;
                let date_str = format_unix_timestamp(f.mtime_secs);
                let digest_str = file_digest_label(m.format, f);
                let mode_str = if f.mode_or_attrs != 0 {
                    format!("0x{:04X}", f.mode_or_attrs)
                } else {
                    "--".to_string()
                };
                println!("{:<20} {:>12}  {:<14}  {:<8} {}", date_str, format_bytes(f.uncompressed_size), digest_str, mode_str, f.rel_path);
            }
            println!("--------------------------------------------------------------------------------");
            let ratio = (total_uncompressed as f64) / (m.total_archive_bytes.max(1) as f64);
            println!("Summary: {} files, {} uncompressed -> {} compressed ({:.2}:1 ratio)",
                m.files.len(), format_bytes(total_uncompressed), format_bytes(m.total_archive_bytes), ratio);
            Ok(())
        }
        "t" => {
            println!("Testing integrity of archive: {}...", archive_path.display());
            let (tx, rx) = sync_channel::<WorkerEvent>(256);
            let telem = Arc::new(PipelineTelemetry::new());
            let arc_clone = archive_path.clone();
            let pass_clone = password.clone();
            let telem_clone = Arc::clone(&telem);
            let dummy_dest = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

            let handle = thread::spawn(move || {
                extract_archive_pipeline(&arc_clone, &dummy_dest, None, true, pass_clone.as_deref(), &telem_clone, &tx)
            });

            while let Ok(ev) = rx.recv() {
                match ev {
                    WorkerEvent::Phase(phase, detail) => println!("[{}] {}", phase, detail),
                    WorkerEvent::Log(l) => println!("{}", l),
                    WorkerEvent::OperationFinished { summary, .. } => println!("\nSUCCESS: {}", summary),
                    WorkerEvent::Error(err) => eprintln!("\nERROR: {}", err),
                    _ => {}
                }
            }
            handle.join().unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::Other, "Thread panicked")))
        }
        "x" => {
            let out_dest = dest.unwrap_or_else(|| {
                let parent = archive_path.parent().unwrap_or_else(|| Path::new("."));
                let stem = archive_path.file_stem().and_then(|s| s.to_str()).unwrap_or("Extracted");
                parent.join(format!("{}_extracted", stem))
            });
            println!("Extracting archive '{}' -> '{}'...", archive_path.display(), out_dest.display());
            let (tx, rx) = sync_channel::<WorkerEvent>(256);
            let telem = Arc::new(PipelineTelemetry::new());
            let arc_clone = archive_path.clone();
            let pass_clone = password.clone();
            let telem_clone = Arc::clone(&telem);
            let dest_clone = out_dest.clone();

            let selected = if positional.len() > 1 {
                let set: BTreeSet<String> = positional[1..].iter().cloned().collect();
                Some(set)
            } else {
                None
            };

            let handle = thread::spawn(move || {
                extract_archive_pipeline(&arc_clone, &dest_clone, selected.as_ref(), false, pass_clone.as_deref(), &telem_clone, &tx)
            });

            while let Ok(ev) = rx.recv() {
                match ev {
                    WorkerEvent::Phase(phase, detail) => println!("[{}] {}", phase, detail),
                    WorkerEvent::Log(l) => println!("{}", l),
                    WorkerEvent::OperationFinished { summary, .. } => println!("\nSUCCESS: {}", summary),
                    WorkerEvent::Error(err) => eprintln!("\nERROR: {}", err),
                    _ => {}
                }
            }
            handle.join().unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::Other, "Thread panicked")))
        }
        "r" => {
            println!("Repairing damaged .oxz archive: {}...", archive_path.display());
            let (tx, rx) = sync_channel::<WorkerEvent>(256);
            let telem = Arc::new(PipelineTelemetry::new());
            let arc_clone = archive_path.clone();
            let pass_clone = password.clone();
            let telem_clone = Arc::clone(&telem);

            let handle = thread::spawn(move || {
                repair_archive_pipeline(&arc_clone, pass_clone.as_deref(), &telem_clone, &tx)
            });

            while let Ok(ev) = rx.recv() {
                match ev {
                    WorkerEvent::Phase(phase, detail) => println!("[{}] {}", phase, detail),
                    WorkerEvent::Log(l) => println!("{}", l),
                    WorkerEvent::OperationFinished { summary, .. } => println!("\nSUCCESS: {}", summary),
                    WorkerEvent::Error(err) => eprintln!("\nERROR: {}", err),
                    _ => {}
                }
            }
            handle.join().unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::Other, "Thread panicked"))).map(|_| ())
        }
        "a" => {
            if positional.len() < 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "No input files or folders provided to pack into '{}'.",
                        archive_path.display()
                    ),
                ));
            }
            let input_paths: Vec<PathBuf> = positional[1..].iter().map(PathBuf::from).collect();
            let format = format_override.unwrap_or_else(|| ArchiveFormat::detect_from_path(&archive_path));
            if format == ArchiveFormat::Rar {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "RAR creation is not supported — .rar archives are list/test/extract only. Choose .oxz, .zip, or .7z.",
                ));
            }
            if !format.supports_encryption()
                && password.as_deref().is_some_and(|pwd| !pwd.is_empty())
            {
                eprintln!(
                    "Warning: encryption is not supported for .{} archives; the -p option is ignored.",
                    format.extension()
                );
            }
            if format_override.is_some() && ArchiveFormat::detect_from_path(&archive_path) != format {
                eprintln!(
                    "Warning: archive path '{}' does not end in .{}; reopening it may detect the wrong format.",
                    archive_path.display(),
                    format.extension()
                );
            }
            if format != ArchiveFormat::Oxz && split != VolumeSplitOption::SingleFile {
                eprintln!("Warning: volume splitting / SFX output is only supported for .oxz archives; the -s option is ignored.");
            }
            println!(
                "Compressing {} input(s) into '{}' ({}, {} preset)...",
                input_paths.len(),
                archive_path.display(),
                format.extension().to_ascii_uppercase(),
                preset.short_label()
            );
            let (tx, rx) = sync_channel::<WorkerEvent>(256);
            let telem = Arc::new(PipelineTelemetry::new());
            let arc_clone = archive_path.clone();
            let pass_clone = password.clone();
            let telem_clone = Arc::clone(&telem);

            let handle = thread::spawn(move || {
                compress_archive_pipeline(
                    &input_paths,
                    &arc_clone,
                    format,
                    preset,
                    split,
                    recovery,
                    pass_clone.as_deref(),
                    &telem_clone,
                    &tx,
                )
            });

            while let Ok(ev) = rx.recv() {
                match ev {
                    WorkerEvent::Phase(phase, detail) => println!("[{}] {}", phase, detail),
                    WorkerEvent::Log(l) => println!("{}", l),
                    WorkerEvent::OperationFinished { summary, .. } => println!("\nSUCCESS: {}", summary),
                    WorkerEvent::Error(err) => eprintln!("\nERROR: {}", err),
                    _ => {}
                }
            }
            handle.join().unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::Other, "Thread panicked"))).map(|_| ())
        }
        _ => unreachable!(),
    };
    if let Some(mut p) = password {
        zeroize_string(&mut p);
    }
    cli_res
}

fn main() -> Result<(), eframe::Error> {
    install_crash_telemetry_hook();

    let args: Vec<String> = env::args().collect();
    if args.len() >= 2 {
        let verb = args[1].to_ascii_lowercase();
        let is_cli = matches!(
            verb.as_str(),
            "a" | "x"
                | "l"
                | "t"
                | "r"
                | "-h"
                | "--help"
                | "help"
                | "-v"
                | "--version"
                | "--install-context-menu"
                | "--uninstall-context-menu"
        );
        if is_cli {
            #[cfg(windows)]
            unsafe {
                extern "system" {
                    fn AttachConsole(dwProcessId: u32) -> i32;
                }
                const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
                AttachConsole(ATTACH_PARENT_PROCESS);
            }
            match run_cli(&args) {
                Ok(()) => {
                    let _ = io::stdout().flush();
                    let _ = io::stderr().flush();
                    std::process::exit(0);
                }
                Err(e) => {
                    eprintln!("ERROR: {}", e);
                    let _ = io::stdout().flush();
                    let _ = io::stderr().flush();
                    std::process::exit(1);
                }
            }
        }
    }

    #[cfg(windows)]
    unsafe {
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1120.0_f32, 740.0_f32])
        .with_min_inner_size([920.0_f32, 620.0_f32])
        .with_resizable(true)
        .with_title(format!(
            "{} v{} — Multi-Format Archive Manager & Self-Healing Backup Engine",
            APP_NAME, APP_VERSION
        ));
    if let Ok(icon) = eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png")) {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        APP_NAME,
        options,
        Box::new(|cc| Box::new(OxideArchiveApp::new(cc))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[test]
    fn sanitize_archive_path_blocks_traversal_and_devices() {
        assert!(sanitize_archive_path("").is_err());
        assert!(sanitize_archive_path("../evil.txt").is_err());
        assert!(sanitize_archive_path("a/../../evil.txt").is_err());
        assert!(sanitize_archive_path("/abs/path").is_err());
        assert!(sanitize_archive_path("C:\\Windows\\win.ini").is_err());
        assert!(sanitize_archive_path("CON").is_err());
        assert!(sanitize_archive_path("nested/nul.txt").is_err());
        assert!(sanitize_archive_path("COM1 .txt").is_err());
        assert!(sanitize_archive_path("trailing.").is_err());
        assert!(sanitize_archive_path("trailing ").is_err());
        assert!(sanitize_archive_path("stream:ads").is_err());

        let ok = sanitize_archive_path("dir/sub/hello.txt").unwrap();
        assert_eq!(ok, PathBuf::from("dir").join("sub").join("hello.txt"));
        let dotted = sanitize_archive_path("./a/./b.txt").unwrap();
        assert_eq!(dotted, PathBuf::from("a").join("b.txt"));
    }

    #[test]
    fn gf256_multiplication_inverse_roundtrip() {
        for a in 1..=255u8 {
            assert_eq!(gf_mul(a, gf_inv(a)), 1, "inverse failed for {a}");
        }
    }

    #[test]
    fn chacha20_stream_matches_offset_slices() {
        let key = [0x42u8; 32];
        let nonce = [0x17u8; 12];
        let plaintext: Vec<u8> = (0..1024).map(|i| ((i * 37 + 11) % 251) as u8).collect();
        let mut full = plaintext.clone();
        chacha20_xor(&key, &nonce, 1, &mut full);

        for (offset, len) in [
            (0usize, 1usize),
            (1, 63),
            (63, 130),
            (5, 200),
            (64, 256),
            (100, 900),
        ] {
            let mut slice = plaintext[offset..offset + len].to_vec();
            chacha20_xor_slice_at(&key, &nonce, offset as u64, &mut slice);
            assert_eq!(
                slice,
                full[offset..offset + len],
                "stream mismatch at offset {offset} with length {len}"
            );
        }
    }

    #[test]
    fn block_transform_filters_roundtrip() {
        let mut data: Vec<u8> = (0..8192).map(|i| ((i * 131 + 7) % 256) as u8).collect();
        for i in (0..data.len() - 5).step_by(37) {
            data[i] = 0xE8;
            data[i + 4] = 0x00;
        }
        let original = data.clone();

        let mut encoded = vec![0u8; original.len()];
        bcj_x86_encode(&original, &mut encoded);
        bcj_x86_decode(&mut encoded);
        assert_eq!(encoded, original);

        let mut delta = vec![0u8; original.len()];
        delta8_encode(&original, &mut delta);
        delta8_decode(&mut delta);
        assert_eq!(delta, original);
    }

    #[test]
    fn timestamp_and_size_formatting() {
        assert_eq!(format_unix_timestamp(0), "--");
        assert_eq!(format_unix_timestamp(1_700_000_000), "2023-11-14 22:13:20");
        assert_eq!(format_unix_timestamp(1_704_067_200), "2024-01-01 00:00:00");
        assert_eq!(format_unix_timestamp(1_709_164_800), "2024-02-29 00:00:00");

        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1_536), "1.5 KB");
        assert_eq!(format_bytes(1_048_576), "1.00 MB");
    }

    #[test]
    fn dos_device_name_detection() {
        assert!(is_dos_device_name("CON"));
        assert!(is_dos_device_name("con.txt"));
        assert!(is_dos_device_name("COM1 .txt"));
        assert!(is_dos_device_name("COM1"));
        assert!(!is_dos_device_name("console.txt"));
    }

    #[test]
    fn recovery_repairs_corrupted_data_shards() {
        let payload: Vec<u8> = (0..1_100_000usize)
            .map(|i| ((i * 73 + i / 97) % 251) as u8)
            .collect();
        let recovery = build_recovery_record(
            &payload,
            RecoveryRedundancy::Percent10,
            3,
            &AtomicBool::new(false),
        )
        .unwrap();

        let mut container = payload.clone();
        container.extend_from_slice(&recovery);
        for offset in [100usize, 5 * RECOVERY_SHARD_SIZE + 37] {
            for byte in &mut container[offset..offset + 512] {
                *byte ^= 0xA5;
            }
        }

        let (repaired, total) = repair_archive_buffer(&mut container).unwrap();
        assert_eq!(repaired, 2);
        assert_eq!(
            total,
            (payload.len() + RECOVERY_SHARD_SIZE - 1) / RECOVERY_SHARD_SIZE
        );
        assert_eq!(&container[..payload.len()], &payload[..]);
    }

    #[test]
    fn repair_rejects_inverted_sfx_trailer_without_panicking() {
        let mut bytes = vec![0u8; 4096];
        let len = bytes.len();
        // Inverted geometry: start (3000) > end (1200). Must be rejected
        // instead of underflowing `end - start`.
        bytes[len - 24..len - 16].copy_from_slice(&3000u64.to_le_bytes());
        bytes[len - 16..len - 8].copy_from_slice(&1200u64.to_le_bytes());
        bytes[len - 8..].copy_from_slice(SFX_TRAILER_MAGIC);
        assert!(repair_archive_buffer(&mut bytes).is_err());
    }

    #[test]
    fn oxz_roundtrip_and_empty_selection_extracts_nothing() {
        let root = std::env::temp_dir().join(format!(
            "oxide-archive-unit-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let src = root.join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("hello.txt"), b"hello oxide archive").unwrap();
        fs::write(src.join("sub").join("data.bin"), (0u8..=255).collect::<Vec<u8>>()).unwrap();
        fs::write(src.join("empty.txt"), b"").unwrap();

        let archive = root.join("roundtrip.oxz");
        let telem = Arc::new(PipelineTelemetry::new());
        let (tx, _rx) = sync_channel::<WorkerEvent>(256);
        compress_archive_pipeline(
            &[src.clone()],
            &archive,
            ArchiveFormat::Oxz,
            CompressionPreset::FastZstd,
            VolumeSplitOption::SingleFile,
            RecoveryRedundancy::Percent5,
            None,
            &telem,
            &tx,
        )
        .unwrap();

        // An empty selection must extract nothing, not everything.
        let empty_out = root.join("empty_out");
        let empty_selection = BTreeSet::new();
        let telem_empty = Arc::new(PipelineTelemetry::new());
        let (tx_empty, _rx_empty) = sync_channel::<WorkerEvent>(256);
        extract_archive_pipeline(
            &archive,
            &empty_out,
            Some(&empty_selection),
            false,
            None,
            &telem_empty,
            &tx_empty,
        )
        .unwrap();
        assert!(!empty_out.join("src").join("hello.txt").exists());

        // A normal extraction reproduces every file byte-for-byte.
        let full_out = root.join("full_out");
        let telem_full = Arc::new(PipelineTelemetry::new());
        let (tx_full, _rx_full) = sync_channel::<WorkerEvent>(256);
        extract_archive_pipeline(
            &archive,
            &full_out,
            None,
            false,
            None,
            &telem_full,
            &tx_full,
        )
        .unwrap();
        assert_eq!(
            fs::read(full_out.join("src").join("hello.txt")).unwrap(),
            b"hello oxide archive"
        );
        assert_eq!(
            fs::read(full_out.join("src").join("sub").join("data.bin")).unwrap(),
            (0u8..=255).collect::<Vec<u8>>()
        );
        assert_eq!(
            fs::read(full_out.join("src").join("empty.txt")).unwrap(),
            Vec::<u8>::new()
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn balanced_multi_block_dict_carry_roundtrip() {
        let root = std::env::temp_dir().join(format!(
            "oxide-archive-multiblock-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        let data: Vec<u8> = (0..9 * 1024 * 1024usize)
            .map(|i| ((i / 1024 + i % 97) % 256) as u8)
            .collect();
        fs::write(src.join("pattern.bin"), &data).unwrap();

        let archive = root.join("multiblock.oxz");
        let telem = Arc::new(PipelineTelemetry::new());
        let (tx, _rx) = sync_channel::<WorkerEvent>(512);
        let manifest = compress_archive_pipeline(
            &[src.clone()],
            &archive,
            ArchiveFormat::Oxz,
            CompressionPreset::BalancedZstd,
            VolumeSplitOption::SingleFile,
            RecoveryRedundancy::Percent5,
            None,
            &telem,
            &tx,
        )
        .unwrap();
        assert!(
            manifest.blocks.len() >= 3,
            "expected a multi-block archive, got {} blocks",
            manifest.blocks.len()
        );
        let out = root.join("out");
        let telem_out = Arc::new(PipelineTelemetry::new());
        let (tx_out, _rx_out) = sync_channel::<WorkerEvent>(512);
        extract_archive_pipeline(
            &archive,
            &out,
            None,
            false,
            None,
            &telem_out,
            &tx_out,
        )
        .unwrap();
        assert_eq!(
            fs::read(out.join("src").join("pattern.bin")).unwrap(),
            data
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn solid_7z_selective_extraction_stays_aligned() {
        let root = std::env::temp_dir().join(format!(
            "oxide-archive-solid7z-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        let a = vec![b'A'; 60_000];
        let b = vec![b'B'; 70_000];
        let c = vec![b'C'; 80_000];
        fs::write(src.join("a.bin"), &a).unwrap();
        fs::write(src.join("b.bin"), &b).unwrap();
        fs::write(src.join("c.bin"), &c).unwrap();

        // Build a genuinely solid archive (all entries share one block).
        let archive = root.join("solid.7z");
        let mut writer = sevenz_rust2::SevenZWriter::create(&archive).unwrap();
        writer.push_source_path(&src, |_| true).unwrap();
        writer.finish().unwrap();

        let out = root.join("out");
        let selected: BTreeSet<String> = ["c.bin".to_string()].into_iter().collect();
        let telem = Arc::new(PipelineTelemetry::new());
        let (tx, _rx) = sync_channel::<WorkerEvent>(256);
        extract_7z_pipeline(
            &archive,
            &out,
            Some(&selected),
            false,
            None,
            &telem,
            &tx,
            Instant::now(),
        )
        .unwrap();

        assert_eq!(fs::read(out.join("c.bin")).unwrap(), c);
        assert!(!out.join("a.bin").exists());
        assert!(!out.join("b.bin").exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn encrypted_zip_roundtrip_and_wrong_password() {
        let root = std::env::temp_dir().join(format!(
            "oxide-archive-enczip-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        let payload: Vec<u8> = (0..120_000usize)
            .map(|i| ((i * 29 + i / 113) % 251) as u8)
            .collect();
        fs::write(src.join("secret.bin"), &payload).unwrap();

        let archive = root.join("encrypted.zip");
        let telem = Arc::new(PipelineTelemetry::new());
        let (tx, _rx) = sync_channel::<WorkerEvent>(256);
        compress_archive_pipeline(
            &[src.clone()],
            &archive,
            ArchiveFormat::Zip,
            CompressionPreset::FastZstd,
            VolumeSplitOption::SingleFile,
            RecoveryRedundancy::None,
            Some("zip-pass-123"),
            &telem,
            &tx,
        )
        .unwrap();

        // Opening without the password must fail with PermissionDenied so the
        // UI can show its unlock prompt.
        assert!(matches!(
            read_archive_manifest(&archive, None),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied
        ));
        let manifest = read_archive_manifest(&archive, Some("zip-pass-123")).unwrap();
        assert!(manifest.is_encrypted);

        let wrong_out = root.join("wrong_out");
        let telem_wrong = Arc::new(PipelineTelemetry::new());
        let (tx_wrong, _rx_wrong) = sync_channel::<WorkerEvent>(256);
        assert!(extract_archive_pipeline(
            &archive,
            &wrong_out,
            None,
            false,
            Some("wrong-password"),
            &telem_wrong,
            &tx_wrong,
        )
        .is_err());

        let out = root.join("out");
        let telem_out = Arc::new(PipelineTelemetry::new());
        let (tx_out, _rx_out) = sync_channel::<WorkerEvent>(256);
        extract_archive_pipeline(
            &archive,
            &out,
            None,
            false,
            Some("zip-pass-123"),
            &telem_out,
            &tx_out,
        )
        .unwrap();
        assert_eq!(
            fs::read(out.join("src").join("secret.bin")).unwrap(),
            payload
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rar_list_extract_encrypted_and_read_only() {
        let rar_candidates = [
            PathBuf::from(r"C:\Program Files\WinRAR\Rar.exe"),
            PathBuf::from(r"C:\Program Files (x86)\WinRAR\Rar.exe"),
        ];
        let rar_creator = rar_candidates
            .into_iter()
            .find(|path| path.is_file())
            .or_else(|| {
                env::var_os("PATH").and_then(|paths| {
                    env::split_paths(&paths)
                        .map(|dir| dir.join(if cfg!(windows) { "Rar.exe" } else { "rar" }))
                        .find(|path| path.is_file())
                })
            });
        let Some(rar_creator) = rar_creator else {
            return; // Only WinRAR's Rar.exe can produce test fixtures.
        };

        let root = std::env::temp_dir().join(format!(
            "oxide-archive-rar-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let src = root.join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        let hello = b"hello rar world".to_vec();
        let data: Vec<u8> = (0..50_000usize).map(|i| (i % 251) as u8).collect();
        fs::write(src.join("hello.txt"), &hello).unwrap();
        fs::write(src.join("sub").join("data.bin"), &data).unwrap();
        fs::write(src.join("empty.txt"), b"").unwrap();

        let make_rar = |archive: &str, extra: &[&str]| -> bool {
            Command::new(&rar_creator)
                .current_dir(&root)
                .arg("a")
                .arg("-r")
                .arg("-m3")
                .args(extra)
                .arg(archive)
                .arg("src")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|status| status.success())
                .unwrap_or(false)
        };
        if !make_rar("plain.rar", &[]) {
            let _ = fs::remove_dir_all(&root);
            return;
        }
        assert!(make_rar("enc.rar", &["-pSecret123"]));
        assert!(make_rar("hdr.rar", &["-hpSecret123"]));

        let plain = root.join("plain.rar");
        let manifest = read_rar_manifest(&plain, None).unwrap();
        assert_eq!(manifest.format, ArchiveFormat::Rar);
        assert!(!manifest.is_encrypted);
        assert_eq!(manifest.files.len(), 3);
        assert!(manifest
            .files
            .iter()
            .any(|f| f.rel_path == "src/hello.txt" && f.uncompressed_size == hello.len() as u64));

        // Full extraction.
        let out_all = root.join("out_all");
        let telem = Arc::new(PipelineTelemetry::new());
        let (tx, _rx) = sync_channel::<WorkerEvent>(256);
        extract_archive_pipeline(&plain, &out_all, None, false, None, &telem, &tx).unwrap();
        assert_eq!(fs::read(out_all.join("src").join("hello.txt")).unwrap(), hello);
        assert_eq!(
            fs::read(out_all.join("src").join("sub").join("data.bin")).unwrap(),
            data
        );
        assert_eq!(
            fs::read(out_all.join("src").join("empty.txt")).unwrap(),
            Vec::<u8>::new()
        );

        // Integrity test.
        let telem_test = Arc::new(PipelineTelemetry::new());
        let (tx_test, _rx_test) = sync_channel::<WorkerEvent>(256);
        extract_archive_pipeline(&plain, &root, None, true, None, &telem_test, &tx_test).unwrap();

        // Selective extraction.
        let selected: BTreeSet<String> = ["src/sub/data.bin".to_string()].into_iter().collect();
        let out_sel = root.join("out_sel");
        let telem_sel = Arc::new(PipelineTelemetry::new());
        let (tx_sel, _rx_sel) = sync_channel::<WorkerEvent>(256);
        extract_archive_pipeline(
            &plain,
            &out_sel,
            Some(&selected),
            false,
            None,
            &telem_sel,
            &tx_sel,
        )
        .unwrap();
        assert!(out_sel.join("src").join("sub").join("data.bin").is_file());
        assert!(!out_sel.join("src").join("hello.txt").exists());

        // Encrypted file data: listing works without a password, extraction needs one.
        let enc = root.join("enc.rar");
        let enc_manifest = read_rar_manifest(&enc, None).unwrap();
        assert!(enc_manifest.is_encrypted);
        let out_enc = root.join("out_enc");
        let telem_enc = Arc::new(PipelineTelemetry::new());
        let (tx_enc, _rx_enc) = sync_channel::<WorkerEvent>(256);
        assert!(extract_archive_pipeline(
            &enc,
            &out_enc,
            None,
            false,
            None,
            &telem_enc,
            &tx_enc,
        )
        .is_err());
        let telem_enc2 = Arc::new(PipelineTelemetry::new());
        let (tx_enc2, _rx_enc2) = sync_channel::<WorkerEvent>(256);
        extract_archive_pipeline(
            &enc,
            &out_enc,
            None,
            false,
            Some("Secret123"),
            &telem_enc2,
            &tx_enc2,
        )
        .unwrap();
        assert_eq!(fs::read(out_enc.join("src").join("hello.txt")).unwrap(), hello);

        // Header-encrypted archives require the password even to list.
        let hdr = root.join("hdr.rar");
        assert!(matches!(
            read_rar_manifest(&hdr, None),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied
        ));
        assert!(matches!(
            read_rar_manifest(&hdr, Some("wrong")),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied
        ));
        assert!(read_rar_manifest(&hdr, Some("Secret123")).unwrap().is_encrypted);

        // RAR creation is intentionally rejected.
        let telem_create = Arc::new(PipelineTelemetry::new());
        let (tx_create, _rx_create) = sync_channel::<WorkerEvent>(256);
        let err = compress_archive_pipeline(
            &[src.clone()],
            &root.join("created.rar"),
            ArchiveFormat::Rar,
            CompressionPreset::FastZstd,
            VolumeSplitOption::SingleFile,
            RecoveryRedundancy::None,
            None,
            &telem_create,
            &tx_create,
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn archive_format_detection_handles_tar_variants() {
        assert_eq!(ArchiveFormat::detect_from_path(Path::new("a.tar")), ArchiveFormat::Tar);
        assert_eq!(ArchiveFormat::detect_from_path(Path::new("a.tar.gz")), ArchiveFormat::TarGz);
        assert_eq!(ArchiveFormat::detect_from_path(Path::new("a.tgz")), ArchiveFormat::TarGz);
        assert_eq!(ArchiveFormat::detect_from_path(Path::new("a.tar.xz")), ArchiveFormat::TarXz);
        assert_eq!(ArchiveFormat::detect_from_path(Path::new("a.txz")), ArchiveFormat::TarXz);
        assert_eq!(ArchiveFormat::detect_from_path(Path::new("a.tar.zst")), ArchiveFormat::TarZst);
        assert_eq!(ArchiveFormat::detect_from_path(Path::new("a.tzst")), ArchiveFormat::TarZst);
    }

    #[test]
    fn output_extension_rewrites_multi_part_extensions() {
        assert_eq!(
            rewrite_output_extension("Backup.oxz", ArchiveFormat::TarGz, VolumeSplitOption::SingleFile),
            "Backup.tar.gz"
        );
        assert_eq!(
            rewrite_output_extension("Backup.tar.gz", ArchiveFormat::Zip, VolumeSplitOption::SingleFile),
            "Backup.zip"
        );
        assert_eq!(
            rewrite_output_extension("Backup.tar.zst", ArchiveFormat::Oxz, VolumeSplitOption::SingleFile),
            "Backup.oxz"
        );
        assert_eq!(
            rewrite_output_extension("Backup.oxz.001", ArchiveFormat::Oxz, VolumeSplitOption::SingleFile),
            "Backup.oxz"
        );
        assert_eq!(
            rewrite_output_extension("Backup.tar.xz", ArchiveFormat::Oxz, VolumeSplitOption::SelfExtractingExe),
            "Backup.exe"
        );
    }

    #[test]
    fn tar_formats_roundtrip_and_verify() {
        let root = std::env::temp_dir().join(format!(
            "oxide-archive-tar-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let src = root.join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        let hello = b"hello tar world".to_vec();
        let data: Vec<u8> = (0..40_000usize).map(|i| (i % 251) as u8).collect();
        fs::write(src.join("hello.txt"), &hello).unwrap();
        fs::write(src.join("sub").join("data.bin"), &data).unwrap();
        fs::write(src.join("empty.txt"), b"").unwrap();

        for format in [
            ArchiveFormat::Tar,
            ArchiveFormat::TarGz,
            ArchiveFormat::TarXz,
            ArchiveFormat::TarZst,
        ] {
            let archive = root.join(format!("archive.{}", format.extension()));
            let telem = Arc::new(PipelineTelemetry::new());
            let (tx, _rx) = sync_channel::<WorkerEvent>(256);
            let manifest = compress_archive_pipeline(
                &[src.clone()],
                &archive,
                format,
                CompressionPreset::BalancedZstd,
                VolumeSplitOption::SingleFile,
                RecoveryRedundancy::None,
                None,
                &telem,
                &tx,
            )
            .unwrap();
            assert_eq!(manifest.format, format);
            assert_eq!(manifest.files.len(), 3);

            let listed = read_archive_manifest(&archive, None).unwrap();
            assert_eq!(listed.format, format);
            assert!(listed.files.iter().any(|f| f.rel_path == "src/hello.txt"));

            let out = root.join(format!("out_{}", format.extension().replace('.', "_")));
            let telem_out = Arc::new(PipelineTelemetry::new());
            let (tx_out, _rx_out) = sync_channel::<WorkerEvent>(256);
            extract_archive_pipeline(&archive, &out, None, false, None, &telem_out, &tx_out)
                .unwrap();
            assert_eq!(fs::read(out.join("src").join("hello.txt")).unwrap(), hello);
            assert_eq!(
                fs::read(out.join("src").join("sub").join("data.bin")).unwrap(),
                data
            );
            assert_eq!(
                fs::read(out.join("src").join("empty.txt")).unwrap(),
                Vec::<u8>::new()
            );

            let telem_test = Arc::new(PipelineTelemetry::new());
            let (tx_test, _rx_test) = sync_channel::<WorkerEvent>(256);
            extract_archive_pipeline(&archive, &root, None, true, None, &telem_test, &tx_test)
                .unwrap();

            let selected: BTreeSet<String> = ["src/sub/data.bin".to_string()].into_iter().collect();
            let out_sel = root.join(format!(
                "sel_{}",
                format.extension().replace('.', "_")
            ));
            let telem_sel = Arc::new(PipelineTelemetry::new());
            let (tx_sel, _rx_sel) = sync_channel::<WorkerEvent>(256);
            extract_archive_pipeline(
                &archive,
                &out_sel,
                Some(&selected),
                false,
                None,
                &telem_sel,
                &tx_sel,
            )
            .unwrap();
            assert!(out_sel.join("src").join("sub").join("data.bin").is_file());
            assert!(!out_sel.join("src").join("hello.txt").exists());
        }

        let _ = fs::remove_dir_all(&root);
    }
}
