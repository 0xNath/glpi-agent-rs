//! Pure-Rust Linux `/sys/block` and `/proc/mounts` hardware & storage collector.
//!
//! Zero external shell commands, zero `unsafe` code.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Default inode utilization threshold (percentage) above which `inode_pressure` is flagged.
pub const DEFAULT_INODE_PRESSURE_PERCENT: f64 = 85.0;

/// Physical or virtual block device media classification.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MediaType {
    Nvme,
    Ssd,
    Hdd,
    Virtual,
    Unknown,
}

/// Block device metadata extracted from `/sys/block/<name>`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockDevice {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub size_bytes: u64,
    pub rotational: bool,
    pub media_type: MediaType,
    pub removable: bool,
}

/// Raw mount entry parsed from `/proc/mounts`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MountEntry {
    pub device: String,
    pub mountpoint: String,
    pub filesystem: String,
    pub options: String,
}

/// Capacity and inode counters for a mounted filesystem.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct MountStats {
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub available_bytes: u64,
    pub inodes_total: u64,
    pub inodes_free: u64,
}

/// Enriched mount point with capacity utilization and inode pressure indicators.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MountUsage {
    pub device: String,
    pub mountpoint: String,
    pub filesystem: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub free_bytes: u64,
    pub used_percent: f64,
    pub free_percent: f64,
    pub inodes_total: u64,
    pub inodes_used: u64,
    pub inodes_free: u64,
    pub inode_used_percent: f64,
    pub inode_pressure: bool,
}

/// Combined storage inventory snapshot for a host.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct StorageSnapshot {
    pub devices: Vec<BlockDevice>,
    pub mounts: Vec<MountUsage>,
}

/// Classifies a Linux block device by its kernel name and `/sys/block/<dev>/queue/rotational`.
pub fn classify_media(name: &str, rotational: bool) -> MediaType {
    if name.starts_with("nvme") {
        MediaType::Nvme
    } else if name.starts_with("vd")
        || name.starts_with("xvd")
        || name.starts_with("dm-")
        || name.starts_with("loop")
        || name.starts_with("ram")
        || name.starts_with("zram")
    {
        MediaType::Virtual
    } else if rotational {
        MediaType::Hdd
    } else if name.starts_with("sd") || name.starts_with("hd") || name.starts_with("mmcblk") {
        MediaType::Ssd
    } else {
        MediaType::Unknown
    }
}

/// Reads and parses block devices from a `/sys/block`-like directory tree.
///
/// Skips `loop*` and `ram*` pseudo-devices and zero-sized devices.
pub fn parse_sys_block_dir(sys_block_root: &Path) -> Vec<BlockDevice> {
    let Ok(entries) = fs::read_dir(sys_block_root) else {
        return Vec::new();
    };
    let mut devices = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("loop") || name.starts_with("ram") {
            continue;
        }
        let dev_dir = entry.path();
        let sectors: u64 = fs::read_to_string(dev_dir.join("size"))
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        if sectors == 0 {
            continue;
        }
        let size_bytes = sectors.saturating_mul(512);
        let rotational = fs::read_to_string(dev_dir.join("queue").join("rotational"))
            .ok()
            .map(|s| s.trim() == "1")
            .unwrap_or(false);
        let removable = fs::read_to_string(dev_dir.join("removable"))
            .ok()
            .map(|s| s.trim() == "1")
            .unwrap_or(false);
        let model = fs::read_to_string(dev_dir.join("device").join("model"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let media_type = classify_media(&name, rotational);
        devices.push(BlockDevice {
            name,
            model,
            size_bytes,
            rotational,
            media_type,
            removable,
        });
    }
    devices.sort_by(|a, b| a.name.cmp(&b.name));
    devices
}

/// Decodes octal escape sequences used in `/proc/mounts` (e.g. `\040` for space).
fn unescape_proc_mount_field(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let oct = &bytes[i + 1..i + 4];
            if oct.iter().all(|b| (b'0'..=b'7').contains(b)) {
                let val = (oct[0] - b'0') * 64 + (oct[1] - b'0') * 8 + (oct[2] - b'0');
                out.push(val as char);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

/// Parses Linux `/proc/mounts` into deduplicated block-backed mount entries (`/dev/*`).
pub fn parse_proc_mounts(text: &str) -> Vec<MountEntry> {
    let mut seen = BTreeSet::new();
    let mut mounts = Vec::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let (Some(dev), Some(mnt), Some(fs_type), Some(opts)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if !dev.starts_with("/dev/") {
            continue;
        }
        let device = unescape_proc_mount_field(dev);
        let mountpoint = unescape_proc_mount_field(mnt);
        if seen.insert((device.clone(), mountpoint.clone())) {
            mounts.push(MountEntry {
                device,
                mountpoint,
                filesystem: fs_type.to_string(),
                options: opts.to_string(),
            });
        }
    }
    mounts.sort_by(|a, b| {
        a.mountpoint
            .cmp(&b.mountpoint)
            .then_with(|| a.device.cmp(&b.device))
    });
    mounts
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

impl MountUsage {
    /// Builds a `MountUsage` from a parsed `/proc/mounts` entry and capacity/inode stats.
    pub fn from_entry_and_stats(
        entry: &MountEntry,
        stats: MountStats,
        inode_pressure_threshold: f64,
    ) -> Self {
        let free_bytes = stats.available_bytes.min(stats.total_bytes);
        let used_bytes = stats.total_bytes.saturating_sub(stats.free_bytes);
        let (used_percent, free_percent) = if stats.total_bytes == 0 {
            (0.0, 0.0)
        } else {
            let used = (used_bytes as f64 * 100.0 / stats.total_bytes as f64).clamp(0.0, 100.0);
            let free = (free_bytes as f64 * 100.0 / stats.total_bytes as f64).clamp(0.0, 100.0);
            (round2(used), round2(free))
        };

        let inodes_used = stats.inodes_total.saturating_sub(stats.inodes_free);
        let inode_used_percent = if stats.inodes_total == 0 {
            0.0
        } else {
            round2((inodes_used as f64 * 100.0 / stats.inodes_total as f64).clamp(0.0, 100.0))
        };
        let inode_pressure =
            stats.inodes_total > 0 && inode_used_percent >= inode_pressure_threshold;

        Self {
            device: entry.device.clone(),
            mountpoint: entry.mountpoint.clone(),
            filesystem: entry.filesystem.clone(),
            total_bytes: stats.total_bytes,
            used_bytes,
            free_bytes,
            used_percent,
            free_percent,
            inodes_total: stats.inodes_total,
            inodes_used,
            inodes_free: stats.inodes_free,
            inode_used_percent,
            inode_pressure,
        }
    }
}

/// Resolves a partition's size in bytes from `/sys/block/<disk>/<part>/size` or `/sys/block/<dev>/size`.
fn lookup_device_size_bytes(sys_block_root: &Path, dev_path: &str) -> u64 {
    let Some(short) = dev_path.strip_prefix("/dev/") else {
        return 0;
    };
    // Direct block device (e.g. /dev/sda or /dev/dm-0)
    if let Ok(text) = fs::read_to_string(sys_block_root.join(short).join("size"))
        && let Ok(sectors) = text.trim().parse::<u64>()
    {
        return sectors.saturating_mul(512);
    }
    // Partition inside a parent block device (e.g. /sys/block/nvme0n1/nvme0n1p1/size)
    if let Ok(entries) = fs::read_dir(sys_block_root) {
        for entry in entries.flatten() {
            let part_size = entry.path().join(short).join("size");
            if let Ok(text) = fs::read_to_string(part_size)
                && let Ok(sectors) = text.trim().parse::<u64>()
            {
                return sectors.saturating_mul(512);
            }
        }
    }
    0
}

/// Collects a `StorageSnapshot` from custom `/sys/block` and `/proc/mounts` paths plus
/// an optional map of `mountpoint -> MountStats` (useful for tests or external stat providers).
pub fn collect_storage_from_paths(
    sys_block_root: &Path,
    proc_mounts_path: &Path,
    mount_stats: &BTreeMap<String, MountStats>,
) -> StorageSnapshot {
    let devices = parse_sys_block_dir(sys_block_root);
    let mounts_text = fs::read_to_string(proc_mounts_path).unwrap_or_default();
    let entries = parse_proc_mounts(&mounts_text);
    let mounts = entries
        .iter()
        .map(|entry| {
            let stats = mount_stats
                .get(&entry.mountpoint)
                .copied()
                .unwrap_or_else(|| {
                    let total = lookup_device_size_bytes(sys_block_root, &entry.device);
                    MountStats {
                        total_bytes: total,
                        free_bytes: 0,
                        available_bytes: 0,
                        inodes_total: 0,
                        inodes_free: 0,
                    }
                });
            MountUsage::from_entry_and_stats(entry, stats, DEFAULT_INODE_PRESSURE_PERCENT)
        })
        .collect();
    StorageSnapshot { devices, mounts }
}

/// Collects storage hardware and mount points from the live Linux host (`/sys/block` & `/proc/mounts`).
pub fn collect_storage() -> StorageSnapshot {
    collect_storage_from_paths(
        Path::new("/sys/block"),
        Path::new("/proc/mounts"),
        &BTreeMap::new(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sys_block_fixture_nvme_ssd_hdd_and_virtual() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // NVMe disk (500 GiB)
        let nvme = root.join("nvme0n1");
        fs::create_dir_all(nvme.join("queue")).unwrap();
        fs::create_dir_all(nvme.join("device")).unwrap();
        fs::write(nvme.join("size"), "976773168\n").unwrap();
        fs::write(nvme.join("queue/rotational"), "0\n").unwrap();
        fs::write(nvme.join("device/model"), "Samsung SSD 980 PRO 500GB   \n").unwrap();
        fs::write(nvme.join("removable"), "0\n").unwrap();

        // Rotational HDD (1 TiB)
        let sda = root.join("sda");
        fs::create_dir_all(sda.join("queue")).unwrap();
        fs::create_dir_all(sda.join("device")).unwrap();
        fs::write(sda.join("size"), "1953525168\n").unwrap();
        fs::write(sda.join("queue/rotational"), "1\n").unwrap();
        fs::write(sda.join("device/model"), "ST1000DM010\n").unwrap();

        // SATA SSD
        let sdb = root.join("sdb");
        fs::create_dir_all(sdb.join("queue")).unwrap();
        fs::write(sdb.join("size"), "488397168\n").unwrap();
        fs::write(sdb.join("queue/rotational"), "0\n").unwrap();

        // Virtual virtio disk
        let vda = root.join("vda");
        fs::create_dir_all(vda.join("queue")).unwrap();
        fs::write(vda.join("size"), "41943040\n").unwrap();
        fs::write(vda.join("queue/rotational"), "0\n").unwrap();

        // Loop device (should be skipped)
        let loop0 = root.join("loop0");
        fs::create_dir_all(&loop0).unwrap();
        fs::write(loop0.join("size"), "102400\n").unwrap();

        let devices = parse_sys_block_dir(root);
        assert_eq!(devices.len(), 4);

        assert_eq!(devices[0].name, "nvme0n1");
        assert_eq!(devices[0].media_type, MediaType::Nvme);
        assert!(!devices[0].rotational);
        assert_eq!(
            devices[0].model.as_deref(),
            Some("Samsung SSD 980 PRO 500GB")
        );
        assert_eq!(devices[0].size_bytes, 976_773_168 * 512);

        assert_eq!(devices[1].name, "sda");
        assert_eq!(devices[1].media_type, MediaType::Hdd);
        assert!(devices[1].rotational);
        assert_eq!(devices[1].model.as_deref(), Some("ST1000DM010"));

        assert_eq!(devices[2].name, "sdb");
        assert_eq!(devices[2].media_type, MediaType::Ssd);
        assert!(!devices[2].rotational);

        assert_eq!(devices[3].name, "vda");
        assert_eq!(devices[3].media_type, MediaType::Virtual);
    }

    #[test]
    fn parses_proc_mounts_and_computes_usage_and_inode_pressure() {
        let proc_mounts = "\
/dev/nvme0n1p2 / ext4 rw,relatime 0 0
tmpfs /run tmpfs rw,nosuid 0 0
/dev/sda1 /mnt/data\\040disk xfs rw,relatime 0 0
/dev/nvme0n1p2 / ext4 rw,relatime 0 0
";
        let entries = parse_proc_mounts(proc_mounts);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].mountpoint, "/");
        assert_eq!(entries[0].filesystem, "ext4");
        assert_eq!(entries[1].mountpoint, "/mnt/data disk");
        assert_eq!(entries[1].filesystem, "xfs");

        let root_usage = MountUsage::from_entry_and_stats(
            &entries[0],
            MountStats {
                total_bytes: 100_000,
                free_bytes: 15_000,
                available_bytes: 10_000,
                inodes_total: 10_000,
                inodes_free: 1_000,
            },
            DEFAULT_INODE_PRESSURE_PERCENT,
        );
        assert_eq!(root_usage.used_bytes, 85_000);
        assert_eq!(root_usage.used_percent, 85.0);
        assert_eq!(root_usage.free_percent, 10.0);
        assert_eq!(root_usage.inodes_used, 9_000);
        assert_eq!(root_usage.inode_used_percent, 90.0);
        assert!(root_usage.inode_pressure);

        let data_usage = MountUsage::from_entry_and_stats(
            &entries[1],
            MountStats {
                total_bytes: 200_000,
                free_bytes: 150_000,
                available_bytes: 150_000,
                inodes_total: 10_000,
                inodes_free: 8_000,
            },
            DEFAULT_INODE_PRESSURE_PERCENT,
        );
        assert_eq!(data_usage.used_percent, 25.0);
        assert_eq!(data_usage.free_percent, 75.0);
        assert!(!data_usage.inode_pressure);
    }
}
