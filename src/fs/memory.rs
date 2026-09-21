// Copyright (c) 2018 Levente Kurusa
// Copyright (c) 2020 Ant Group
//
// SPDX-License-Identifier: Apache-2.0 or MIT
//

//! This module contains the implementation of the `memory` cgroup subsystem.
//!
//! See the Kernel's documentation for more information about this subsystem, found at:
//!  [Documentation/cgroup-v1/memory.txt](https://www.kernel.org/doc/Documentation/cgroup-v1/memory.txt)
use log::warn;
use std::collections::HashMap;
use std::error::Error as _;
use std::path::PathBuf;
use std::sync::mpsc::Receiver;

use crate::fs::error::ErrorKind::*;
use crate::fs::error::*;
use crate::fs::events;
use crate::fs::{optional_read, parse_max_value};
use crate::stats::MemoryStats;

use crate::fs::{
    ControllIdentifier, ControllerInternal, Controllers, CustomizedAttribute, MaxValue,
    MemoryResources, Resources, Subsystem,
};

/// A controller that allows controlling the `memory` subsystem of a Cgroup.
///
/// In essence, using the memory controller, the user can gather statistics about the memory usage
/// of the tasks in the control group. Additonally, one can also set powerful limits on their
/// memory usage.
#[derive(Debug, Clone)]
pub struct MemController {
    base: PathBuf,
    path: PathBuf,
    v2: bool,
    v2_root: Option<PathBuf>,
}

#[derive(Default, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SetMemory {
    pub low: Option<MaxValue>,
    pub high: Option<MaxValue>,
    pub min: Option<MaxValue>,
    pub max: Option<MaxValue>,
}

/// A v1 memory and memory-plus-swap request that cannot be applied together.
/// This is the source of [`ErrorKind::InvalidOperation`] for an invalid pair.
#[derive(Debug, thiserror::Error)]
#[error("invalid v1 limits (memory {memory}, memsw {memsw}), expected memory <= memsw with -1 for unlimited")]
#[non_exhaustive]
pub struct InvalidMemoryLimits {
    /// Requested memory hard limit in bytes.
    pub memory: i64,
    /// Requested combined memory and swap limit in bytes.
    pub memsw: i64,
}

/// Controls statistics and controls about the OOM killer operating in this control group.
#[derive(Default, Debug, PartialEq, Eq, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct OomControl {
    /// If true, the OOM killer has been disabled for the tasks in this control group.
    pub oom_kill_disable: bool,
    /// Is the OOM killer currently running for the tasks in the control group?
    pub under_oom: bool,
    /// How many tasks were killed by the OOM killer so far.
    pub oom_kill: u64,
}

/// A malformed record in a keyed memory controller file. The reading layer
/// retains the file path and full original text in [`ReadFileError::Parse`].
#[derive(Debug, thiserror::Error)]
#[error("line {line}, {rule}, got {input:?}")]
#[non_exhaustive]
pub struct KeyedParseError {
    /// One-based record number. A missing key points just past the last record.
    pub line: usize,
    /// Original line without its terminator, or empty at end of input.
    pub input: String,
    /// The format constraint that failed, including the key when relevant.
    pub rule: String,
    /// The original conversion error for malformed numbers.
    #[source]
    pub cause: Option<std::num::ParseIntError>,
}

type Parsed<T> = std::result::Result<T, KeyedParseError>;

#[derive(Clone, Copy)]
struct Record<'a> {
    line: usize,
    input: &'a str,
}

impl<'a> Record<'a> {
    fn invalid(self, rule: impl Into<String>) -> KeyedParseError {
        KeyedParseError {
            line: self.line,
            input: self.input.to_owned(),
            rule: rule.into(),
            cause: None,
        }
    }

    fn number<T>(self, text: &str, rule: &'static str) -> Parsed<T>
    where
        T: std::str::FromStr<Err = std::num::ParseIntError>,
    {
        text.parse().map_err(|cause| KeyedParseError {
            cause: Some(cause),
            ..self.invalid(rule)
        })
    }

    fn counter(self) -> Parsed<(&'a str, u64)> {
        let mut fields = self.input.split_whitespace();
        match (fields.next(), fields.next(), fields.next()) {
            (Some(key), Some(value), None) => Ok((
                key,
                self.number(value, "expected an unsigned 64-bit counter")?,
            )),
            _ => Err(self.invalid("expected exactly one key and one counter")),
        }
    }
}

fn records(input: &str) -> impl Iterator<Item = Record<'_>> {
    input.lines().enumerate().map(|(index, input)| Record {
        line: index + 1,
        input,
    })
}

fn missing_key(input: &str, key: &str) -> KeyedParseError {
    Record {
        line: input.lines().count() + 1,
        input: "",
    }
    .invalid(format!("missing required key {key:?}"))
}

fn parse_oom_control(input: &str) -> Parsed<OomControl> {
    let mut oom_kill_disable = None;
    let mut under_oom = None;
    let mut oom_kill = None;

    for record in records(input) {
        let (key, value) = record.counter()?;
        let duplicate = match key {
            "oom_kill_disable" if value <= 1 => oom_kill_disable.replace(value == 1).is_some(),
            "under_oom" if value <= 1 => under_oom.replace(value == 1).is_some(),
            "oom_kill" => oom_kill.replace(value).is_some(),
            "oom_kill_disable" | "under_oom" => {
                return Err(record.invalid(format!("expected 0 or 1 for {key:?}")));
            }
            _ => false,
        };
        if duplicate {
            return Err(record.invalid(format!("duplicate key {key:?}")));
        }
    }

    Ok(OomControl {
        oom_kill_disable: oom_kill_disable.ok_or_else(|| missing_key(input, "oom_kill_disable"))?,
        under_oom: under_oom.ok_or_else(|| missing_key(input, "under_oom"))?,
        // Older kernels do not expose this counter.
        oom_kill: oom_kill.unwrap_or(0),
    })
}

/// Contains statistics about the NUMA locality of the control group's tasks.
#[derive(Default, Debug, PartialEq, Eq, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct NumaStat {
    /// Total amount of pages used by the control group.
    pub total_pages: u64,
    /// Total amount of pages used by the control group, broken down by NUMA node.
    pub total_pages_per_node: Vec<u64>,
    /// Total amount of file pages used by the control group.
    pub file_pages: u64,
    /// Total amount of file pages used by the control group, broken down by NUMA node.
    pub file_pages_per_node: Vec<u64>,
    /// Total amount of anonymous pages used by the control group.
    pub anon_pages: u64,
    /// Total amount of anonymous pages used by the control group, broken down by NUMA node.
    pub anon_pages_per_node: Vec<u64>,
    /// Total amount of unevictable pages used by the control group.
    pub unevictable_pages: u64,
    /// Total amount of unevictable pages used by the control group, broken down by NUMA node.
    pub unevictable_pages_per_node: Vec<u64>,

    /// Same as `total_pages`, but includes the descedant control groups' number as well.
    pub hierarchical_total_pages: u64,
    /// Same as `total_pages_per_node`, but includes the descedant control groups' number as well.
    pub hierarchical_total_pages_per_node: Vec<u64>,
    /// Same as `file_pages`, but includes the descedant control groups' number as well.
    pub hierarchical_file_pages: u64,
    /// Same as `file_pages_per_node`, but includes the descedant control groups' number as well.
    pub hierarchical_file_pages_per_node: Vec<u64>,
    /// Same as `anon_pages`, but includes the descedant control groups' number as well.
    pub hierarchical_anon_pages: u64,
    /// Same as `anon_pages_per_node`, but includes the descedant control groups' number as well.
    pub hierarchical_anon_pages_per_node: Vec<u64>,
    /// Same as `unevictable`, but includes the descedant control groups' number as well.
    pub hierarchical_unevictable_pages: u64,
    /// Same as `unevictable_per_node`, but includes the descedant control groups' number as well.
    pub hierarchical_unevictable_pages_per_node: Vec<u64>,
}

fn parse_numa_stat(input: &str) -> Parsed<NumaStat> {
    const BASE_KEYS: [&str; 4] = ["total", "file", "anon", "unevictable"];
    const HIERARCHICAL_KEYS: [&str; 4] = [
        "hierarchical_total",
        "hierarchical_file",
        "hierarchical_anon",
        "hierarchical_unevictable",
    ];

    let mut rows = HashMap::new();
    let mut expected_nodes = None;
    for record in records(input) {
        let mut fields = record.input.split_whitespace();
        let (key, total) = fields
            .next()
            .and_then(|field| field.split_once('='))
            .filter(|(key, _)| !key.is_empty())
            .ok_or_else(|| record.invalid("expected a nonempty key followed by =total"))?;
        let total = record.number::<u64>(total, "expected an unsigned page total")?;
        let mut nodes = Vec::new();
        let mut counts = Vec::new();
        for field in fields {
            let (node, count) = field
                .split_once('=')
                .ok_or_else(|| record.invalid("expected N<node>=<pages>"))?;
            let node = node
                .strip_prefix('N')
                .filter(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
                .ok_or_else(|| record.invalid("expected N followed by a decimal node ID"))?;
            let node = record.number::<u32>(node, "node ID exceeds u32")?;
            if nodes.contains(&node) {
                return Err(record.invalid(format!("duplicate NUMA node N{node}")));
            }
            nodes.push(node);
            counts.push(record.number::<u64>(count, "expected an unsigned node page count")?);
        }
        if nodes.is_empty() {
            return Err(record.invalid("expected at least one NUMA node"));
        }
        // The public vectors have no node IDs. Keep one node order across
        // the rows represented in NumaStat, including hierarchical rows.
        if BASE_KEYS.contains(&key) || HIERARCHICAL_KEYS.contains(&key) {
            match &expected_nodes {
                None => expected_nodes = Some(nodes),
                Some(ids) if *ids != nodes => {
                    return Err(record.invalid("inconsistent NUMA node IDs or order"));
                }
                _ => {}
            }
        }
        if rows.insert(key, (total, counts)).is_some() {
            return Err(record.invalid(format!("duplicate key {key:?}")));
        }
    }

    for key in BASE_KEYS {
        if !rows.contains_key(key) {
            return Err(missing_key(input, key));
        }
    }
    // Older kernels may omit the entire hierarchical group.
    if HIERARCHICAL_KEYS.iter().any(|key| rows.contains_key(key)) {
        for key in HIERARCHICAL_KEYS {
            if !rows.contains_key(key) {
                return Err(missing_key(input, key));
            }
        }
    }

    let mut get = |key: &str| rows.remove(key).unwrap_or_default();
    let total = get("total");
    let file = get("file");
    let anon = get("anon");
    let unevictable = get("unevictable");
    let hierarchical_total = get("hierarchical_total");
    let hierarchical_file = get("hierarchical_file");
    let hierarchical_anon = get("hierarchical_anon");
    let hierarchical_unevictable = get("hierarchical_unevictable");

    Ok(NumaStat {
        total_pages: total.0,
        total_pages_per_node: total.1,
        file_pages: file.0,
        file_pages_per_node: file.1,
        anon_pages: anon.0,
        anon_pages_per_node: anon.1,
        unevictable_pages: unevictable.0,
        unevictable_pages_per_node: unevictable.1,
        hierarchical_total_pages: hierarchical_total.0,
        hierarchical_total_pages_per_node: hierarchical_total.1,
        hierarchical_file_pages: hierarchical_file.0,
        hierarchical_file_pages_per_node: hierarchical_file.1,
        hierarchical_anon_pages: hierarchical_anon.0,
        hierarchical_anon_pages_per_node: hierarchical_anon.1,
        hierarchical_unevictable_pages: hierarchical_unevictable.0,
        hierarchical_unevictable_pages_per_node: hierarchical_unevictable.1,
    })
}

#[derive(Default, Debug, PartialEq, Eq, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MemoryStat {
    pub cache: u64,
    pub rss: u64,
    pub rss_huge: u64,
    pub shmem: u64,
    pub mapped_file: u64,
    pub dirty: u64,
    pub writeback: u64,
    pub swap: u64,
    pub pgpgin: u64,
    pub pgpgout: u64,
    pub pgfault: u64,
    pub pgmajfault: u64,
    pub inactive_anon: u64,
    pub active_anon: u64,
    pub inactive_file: u64,
    pub active_file: u64,
    pub unevictable: u64,
    pub hierarchical_memory_limit: i64,
    pub hierarchical_memsw_limit: i64,
    pub total_cache: u64,
    pub total_rss: u64,
    pub total_rss_huge: u64,
    pub total_shmem: u64,
    pub total_mapped_file: u64,
    pub total_dirty: u64,
    pub total_writeback: u64,
    pub total_swap: u64,
    pub total_pgpgin: u64,
    pub total_pgpgout: u64,
    pub total_pgfault: u64,
    pub total_pgmajfault: u64,
    pub total_inactive_anon: u64,
    pub total_active_anon: u64,
    pub total_inactive_file: u64,
    pub total_active_file: u64,
    pub total_unevictable: u64,
    pub raw: HashMap<String, u64>,
}

// Kernels may add keys. Validate the entire file even when a caller
// consumes only one counter, so a malformed suffix cannot be lost.
fn parse_counters(input: &str) -> Parsed<HashMap<String, u64>> {
    let mut raw = HashMap::new();
    for record in records(input) {
        let (key, value) = record.counter()?;
        if raw.insert(key.to_owned(), value).is_some() {
            return Err(record.invalid(format!("duplicate key {key:?}")));
        }
    }
    if raw.is_empty() {
        return Err(Record { line: 1, input }.invalid("expected at least one counter"));
    }
    Ok(raw)
}

fn parse_swap_events(input: &str) -> Parsed<u64> {
    parse_counters(input)?
        .get("fail")
        .copied()
        .ok_or_else(|| missing_key(input, "fail"))
}

fn parse_memory_stat(input: &str) -> Parsed<MemoryStat> {
    let raw = parse_counters(input)?;
    Ok(MemoryStat {
        cache: *raw.get("cache").unwrap_or(&0),
        rss: *raw.get("rss").unwrap_or(&0),
        rss_huge: *raw.get("rss_huge").unwrap_or(&0),
        shmem: *raw.get("shmem").unwrap_or(&0),
        mapped_file: *raw.get("mapped_file").unwrap_or(&0),
        dirty: *raw.get("dirty").unwrap_or(&0),
        writeback: *raw.get("writeback").unwrap_or(&0),
        swap: *raw.get("swap").unwrap_or(&0),
        pgpgin: *raw.get("pgpgin").unwrap_or(&0),
        pgpgout: *raw.get("pgpgout").unwrap_or(&0),
        pgfault: *raw.get("pgfault").unwrap_or(&0),
        pgmajfault: *raw.get("pgmajfault").unwrap_or(&0),
        inactive_anon: *raw.get("inactive_anon").unwrap_or(&0),
        active_anon: *raw.get("active_anon").unwrap_or(&0),
        inactive_file: *raw.get("inactive_file").unwrap_or(&0),
        active_file: *raw.get("active_file").unwrap_or(&0),
        unevictable: *raw.get("unevictable").unwrap_or(&0),
        hierarchical_memory_limit: *raw.get("hierarchical_memory_limit").unwrap_or(&0) as i64,
        hierarchical_memsw_limit: *raw.get("hierarchical_memsw_limit").unwrap_or(&0) as i64,
        total_cache: *raw.get("total_cache").unwrap_or(&0),
        total_rss: *raw.get("total_rss").unwrap_or(&0),
        total_rss_huge: *raw.get("total_rss_huge").unwrap_or(&0),
        total_shmem: *raw.get("total_shmem").unwrap_or(&0),
        total_mapped_file: *raw.get("total_mapped_file").unwrap_or(&0),
        total_dirty: *raw.get("total_dirty").unwrap_or(&0),
        total_writeback: *raw.get("total_writeback").unwrap_or(&0),
        total_swap: *raw.get("total_swap").unwrap_or(&0),
        total_pgpgin: *raw.get("total_pgpgin").unwrap_or(&0),
        total_pgpgout: *raw.get("total_pgpgout").unwrap_or(&0),
        total_pgfault: *raw.get("total_pgfault").unwrap_or(&0),
        total_pgmajfault: *raw.get("total_pgmajfault").unwrap_or(&0),
        total_inactive_anon: *raw.get("total_inactive_anon").unwrap_or(&0),
        total_active_anon: *raw.get("total_active_anon").unwrap_or(&0),
        total_inactive_file: *raw.get("total_inactive_file").unwrap_or(&0),
        total_active_file: *raw.get("total_active_file").unwrap_or(&0),
        total_unevictable: *raw.get("total_unevictable").unwrap_or(&0),
        raw,
    })
}

/// Combined memory and swap statistics on v1, or swap alone on v2.
#[derive(Debug, Default, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MemSwap {
    /// How many times the limit has been hit.
    pub fail_cnt: u64,
    /// Limit in bytes. On v2, `-1` means unlimited.
    pub limit_in_bytes: i64,
    /// Current usage in bytes. At the v2 root, zero can mean the counter is absent.
    pub usage_in_bytes: u64,
    /// Peak usage in bytes, or zero when the v2 peak counter is absent.
    pub max_usage_in_bytes: u64,
}

/// State of and statistics gathered by the kernel about the memory usage of the control group's
/// tasks.
#[derive(Debug, Default, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Memory {
    /// How many times the limit has been hit.
    pub fail_cnt: u64,
    /// The limit in bytes of the memory usage of the control group's tasks.
    pub limit_in_bytes: i64,
    /// Current memory usage in bytes. At the v2 root, zero can mean the counter is absent.
    pub usage_in_bytes: u64,
    /// The maximum observed usage of memory by the control group's tasks.
    pub max_usage_in_bytes: u64,
    /// Whether moving charges at immigrate is allowed.
    pub move_charge_at_immigrate: u64,
    /// Contains various statistics about the NUMA locality of the control group's tasks.
    ///
    /// The format of this field (as lifted from the kernel sources):
    /// ```text
    /// total=<total pages> N0=<node 0 pages> N1=<node 1 pages> ...
    /// file=<total file pages> N0=<node 0 pages> N1=<node 1 pages> ...
    /// anon=<total anon pages> N0=<node 0 pages> N1=<node 1 pages> ...
    /// unevictable=<total anon pages> N0=<node 0 pages> N1=<node 1 pages> ...
    /// hierarchical_<counter>=<counter pages> N0=<node 0 pages> N1=<node 1 pages> ...
    /// ```
    pub numa_stat: NumaStat,
    /// Various statistics and control information about the Out Of Memory killer.
    pub oom_control: OomControl,
    /// Allows setting a limit to memory usage which is enforced when the system (note, _not_ the
    /// control group) detects memory pressure.
    pub soft_limit_in_bytes: i64,
    /// Contains a wide array of statistics about the memory usage of the tasks in the control
    /// group.
    pub stat: MemoryStat,
    /// Per-cgroup swappiness on v1. On v2, [`MemController::memory_stat`]
    /// returns zero because that setting is unavailable. Read swap usage in
    /// bytes through [`MemController::memswap`] instead.
    pub swappiness: u64,
    /// If set, then under OOM conditions, the kernel will try to reclaim memory from the children
    /// of the offending process too. By default, this is not allowed.
    pub use_hierarchy: u64,
}

/// The current state of and gathered statistics about the kernel's memory usage for TCP-related
/// data structures.
#[derive(Debug, Default, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Tcp {
    /// How many times the limit has been hit.
    pub fail_cnt: u64,
    /// The limit in bytes of the memory usage of the kernel's TCP buffers by control group's
    /// tasks.
    pub limit_in_bytes: i64,
    /// The current memory used by the kernel's TCP buffers related to these tasks.
    pub usage_in_bytes: u64,
    /// The observed maximum usage of memory by the kernel's TCP buffers (that originated from
    /// these tasks).
    pub max_usage_in_bytes: u64,
}

/// Gathered statistics and the current state of limitation of the kernel's memory usage. Note that
/// this is per-cgroup, so the kernel can of course use more memory, but it will fail operations by
/// these tasks if it would think that the limits here would be violated. It's important to note
/// that interrupts in particular might not be able to enforce these limits.
#[derive(Debug, Default, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Kmem {
    /// How many times the limit has been hit.
    pub fail_cnt: u64,
    /// The limit in bytes of the kernel memory used by the control group's tasks.
    pub limit_in_bytes: i64,
    /// The current usage of kernel memory used by the control group's tasks, in bytes.
    pub usage_in_bytes: u64,
    /// The maximum observed usage of kernel memory used by the control group's tasks, in bytes.
    pub max_usage_in_bytes: u64,
    /// Contains information about the memory usage of the kernel's caches, per control group.
    pub slabinfo: String,
}

// A single read may encounter several controls that are absent at the v2
// root. Validate memory.stat once, and reuse it if the caller needs it too.
struct MemoryReader<'a> {
    controller: &'a MemController,
    stat: Option<MemoryStat>,
}

impl MemoryReader<'_> {
    fn optional_at_v2_root<T>(&mut self, value: Result<T>) -> Result<Option<T>> {
        let controller = self.controller;
        match value {
            Err(error)
                if error.is_not_found()
                    && controller.v2_root.as_ref() == Some(&controller.path) =>
            {
                if self.stat.is_none() {
                    self.stat = Some(controller.read_raw_value("memory.stat", parse_memory_stat)?);
                }
                Ok(None)
            }
            other => other.map(Some),
        }
    }

    fn limit(&mut self, name: &str) -> Result<Option<MaxValue>> {
        self.optional_at_v2_root(self.controller.read_value(name, parse_max_value))
    }

    fn counters(mut self) -> Result<MemoryCounters> {
        let controller = self.controller;
        let (totals, use_hierarchy) = if controller.v2 {
            let totals = MemoryStats {
                limit: self.limit("memory.max")?.unwrap_or(MaxValue::Max).to_i64(),
                usage: self
                    .optional_at_v2_root(controller.usage_in_bytes_v2())?
                    .unwrap_or(0),
                max_usage: optional_read(controller.read_value("memory.peak", str::parse::<u64>))?,
                fail_cnt: 0,
            };
            (totals, 0)
        } else {
            let totals = MemoryStats {
                fail_cnt: controller.read_value("memory.failcnt", str::parse::<u64>)?,
                limit: controller.limit_in_bytes_v1()?,
                usage: controller.read_value("memory.usage_in_bytes", str::parse::<u64>)?,
                max_usage: controller.read_value("memory.max_usage_in_bytes", str::parse::<u64>)?,
            };
            (
                totals,
                controller.read_value("memory.use_hierarchy", str::parse::<u64>)?,
            )
        };
        Ok(MemoryCounters {
            totals,
            use_hierarchy,
            stat: match self.stat {
                Some(stat) => stat,
                None => controller.read_raw_value("memory.stat", parse_memory_stat)?,
            },
        })
    }
}

// Only the counters shared by the full memory reader and manager statistics.
pub(crate) struct MemoryCounters {
    pub totals: MemoryStats,
    pub use_hierarchy: u64,
    pub stat: MemoryStat,
}

impl MemoryResources {
    pub(super) fn validate_v2(&self) -> Result<()> {
        if self.swappiness.is_some() {
            return Err(Error::new(CgroupVersion));
        }
        validate_v2_soft_limit(self.memory_soft_limit)
    }
}

// memory.low protects memory against reclaim. Its "max" setting would
// request maximum protection, not remove a v1 soft limit.
pub(crate) fn validate_v2_soft_limit(limit: Option<i64>) -> Result<()> {
    if limit == Some(-1) {
        return Err(Error::new(CgroupVersion));
    }
    Ok(())
}

impl ControllerInternal for MemController {
    fn control_type(&self) -> Controllers {
        Controllers::Mem
    }
    fn get_path(&self) -> &PathBuf {
        &self.path
    }
    fn get_path_mut(&mut self) -> &mut PathBuf {
        &mut self.path
    }
    fn get_base(&self) -> &PathBuf {
        &self.base
    }

    fn is_v2(&self) -> bool {
        self.v2
    }

    fn apply(&self, res: &Resources) -> Result<()> {
        // get the resources that apply to this controller
        let memres: &MemoryResources = &res.memory;

        if self.v2 {
            memres.validate_v2()?;
        }

        let mut swap = memres.memory_swap_limit;
        if let Some(memory) = memres.memory_hard_limit {
            if let (false, Some(memsw)) = (self.v2, swap) {
                self.set_v1_limits(memory, memsw)?;
                swap = None;
            } else {
                self.set_limit(memory)?;
            }
        }
        if let Some(limit) = memres.memory_soft_limit {
            self.set_soft_limit(limit)?;
        }
        if let Some(limit) = memres.kernel_memory_limit {
            self.set_kmem_limit(limit)?;
        }
        if let Some(limit) = swap {
            self.set_memswap_limit(limit)?;
        }
        if let Some(limit) = memres.kernel_tcp_memory_limit {
            self.set_tcp_limit(limit)?;
        }
        if let Some(swappiness) = memres.swappiness {
            self.set_swappiness(swappiness)?;
        }

        self.apply_attributes(&memres.attrs)
    }
}

impl MemController {
    /// Construct a memory controller at `point`. On v2, an empty `root`
    /// designates `point` as the hierarchy root. Pass the hierarchy root
    /// explicitly when constructing a child directly.
    pub fn new(point: PathBuf, root: PathBuf, v2: bool) -> Self {
        Self {
            v2_root: super::v2_hierarchy_root(&point, &root, v2),
            base: root,
            path: point,
            v2,
        }
    }

    // The kernel enforces memory <= memsw after each write. A finite
    // memsw below the current memory limit must wait for memory to shrink.
    // Concurrent writers can still invalidate the order after this read.
    pub(crate) fn set_v1_limits(&self, memory: i64, memsw: i64) -> Result<()> {
        if memory < -1 || memsw < -1 || (memsw != -1 && (memory == -1 || memory > memsw)) {
            return Err(Error::with_cause(
                InvalidOperation,
                InvalidMemoryLimits { memory, memsw },
            ));
        }
        if memsw != -1 {
            let current = self.limit_in_bytes_v1()?;
            // v1 reports an unlimited limit as PAGE_COUNTER_MAX * PAGE_SIZE.
            // Regular-file fixtures can echo the literal -1 written by set_limit.
            if current == -1 || current > memsw {
                self.set_limit(memory)?;
                return self.set_memswap_limit(memsw);
            }
        }
        self.set_memswap_limit(memsw)?;
        self.set_limit(memory)
    }

    // for v2
    pub fn set_mem(&self, m: SetMemory) -> Result<()> {
        let values = vec![
            (m.high, "memory.high"),
            (m.low, "memory.low"),
            (m.max, "memory.max"),
            (m.min, "memory.min"),
        ];
        for value in values {
            let v = value.0;
            let f = value.1;
            if let Some(v) = v {
                let v = v.to_string();
                self.write_value(f, &v)?;
            }
        }
        Ok(())
    }

    // Limit updates need only the current v1 limit or v2 usage. Neither
    // precondition can use a default when the required counter is missing.
    fn limit_in_bytes_v1(&self) -> Result<i64> {
        self.read_value("memory.limit_in_bytes", str::parse::<i64>)
    }

    pub(crate) fn usage_in_bytes_v2(&self) -> Result<u64> {
        self.read_value("memory.current", str::parse::<u64>)
    }

    fn reader(&self) -> MemoryReader<'_> {
        MemoryReader {
            controller: self,
            stat: None,
        }
    }

    #[cfg(feature = "oci")]
    pub(crate) fn memory_counters(&self) -> Result<MemoryCounters> {
        self.reader().counters()
    }

    /// Read v2 memory protections and limits. Returns [`ErrorKind::CgroupVersion`] on v1.
    ///
    /// At the hierarchy root, a missing control is `None` if `memory.stat`
    /// is readable and valid. Children require all four controls.
    pub fn get_mem(&self) -> Result<SetMemory> {
        if !self.v2 {
            return Err(Error::new(CgroupVersion));
        }
        let mut reader = self.reader();
        Ok(SetMemory {
            high: reader.limit("memory.high")?,
            low: reader.limit("memory.low")?,
            max: reader.limit("memory.max")?,
            min: reader.limit("memory.min")?,
        })
    }

    /// Read memory statistics, retaining [`ReadFileError`] context on failure.
    /// Keyed file errors include a [`KeyedParseError`] as the parser source.
    /// On v2, `swappiness` is always zero and swap usage is read separately
    /// by [`Self::memswap`]. Missing v2 peak or v1 NUMA, move-charge
    /// and swappiness files default only on `ENOENT`.
    ///
    /// At the v2 hierarchy root, `memory.stat` remains required. Missing
    /// `memory.max` means unlimited (`-1`), missing `memory.low` means zero
    /// protection, and `0` for a missing `memory.current` indicates that the
    /// kernel exposes no usage counter. Children require `memory.current`,
    /// `memory.max` and `memory.low`. Only [`Self::get_mem`] reads `memory.high`
    /// and `memory.min`.
    pub fn memory_stat(&self) -> Result<Memory> {
        let mut reader = self.reader();
        let soft_limit_in_bytes = if self.v2 {
            reader
                .limit("memory.low")?
                .unwrap_or(MaxValue::Value(0))
                .to_i64()
        } else {
            self.read_value("memory.soft_limit_in_bytes", str::parse::<i64>)?
        };
        let counters = reader.counters()?;
        let mut memory = Memory {
            fail_cnt: counters.totals.fail_cnt,
            limit_in_bytes: counters.totals.limit,
            usage_in_bytes: counters.totals.usage,
            max_usage_in_bytes: counters.totals.max_usage,
            soft_limit_in_bytes,
            stat: counters.stat,
            use_hierarchy: counters.use_hierarchy,
            ..Memory::default()
        };
        if self.v2 {
            return Ok(memory);
        }

        memory.move_charge_at_immigrate =
            optional_read(self.read_value("memory.move_charge_at_immigrate", str::parse::<u64>))?;
        memory.numa_stat = optional_read(self.read_raw_value("memory.numa_stat", parse_numa_stat))?;
        memory.oom_control = self.read_raw_value("memory.oom_control", parse_oom_control)?;
        memory.swappiness = optional_read(self.read_value("memory.swappiness", str::parse::<u64>))?;
        Ok(memory)
    }

    pub(crate) fn kmem_counters(&self) -> Result<MemoryStats> {
        if self.v2 {
            return Err(Error::new(CgroupVersion));
        }
        Ok(MemoryStats {
            fail_cnt: self.read_value("memory.kmem.failcnt", str::parse::<u64>)?,
            limit: match self.read_value("memory.kmem.limit_in_bytes", str::parse::<i64>) {
                Err(error) if error.is_not_found() => -1,
                result => result?,
            },
            usage: self.read_value("memory.kmem.usage_in_bytes", str::parse::<u64>)?,
            max_usage: self.read_value("memory.kmem.max_usage_in_bytes", str::parse::<u64>)?,
        })
    }

    /// Read v1 kernel memory counters. Returns [`ErrorKind::CgroupVersion`] on v2.
    /// Some v1 kernels omit the deprecated kmem limit. Only a missing limit
    /// maps to `-1`, and only a missing slabinfo file maps to an empty string.
    pub fn kmem_stat(&self) -> Result<Kmem> {
        let totals = self.kmem_counters()?;
        Ok(Kmem {
            fail_cnt: totals.fail_cnt,
            limit_in_bytes: totals.limit,
            usage_in_bytes: totals.usage,
            max_usage_in_bytes: totals.max_usage,
            slabinfo: optional_read(self.read_value("memory.kmem.slabinfo", str::parse::<String>))?,
        })
    }

    /// Read v1 TCP memory counters. Returns [`ErrorKind::CgroupVersion`] on v2.
    pub fn kmem_tcp_stat(&self) -> Result<Tcp> {
        if self.v2 {
            return Err(Error::new(CgroupVersion));
        }
        Ok(Tcp {
            fail_cnt: self.read_value("memory.kmem.tcp.failcnt", str::parse::<u64>)?,
            limit_in_bytes: self.read_value("memory.kmem.tcp.limit_in_bytes", str::parse::<i64>)?,
            usage_in_bytes: self.read_value("memory.kmem.tcp.usage_in_bytes", str::parse::<u64>)?,
            max_usage_in_bytes: self
                .read_value("memory.kmem.tcp.max_usage_in_bytes", str::parse::<u64>)?,
        })
    }

    /// Read v2 swap statistics. Missing events and peak files default to
    /// zero. If `memory.swap.events` exists, it must contain a `fail` counter.
    /// At the v2 root, a missing swap limit means unlimited (`-1`) and
    /// missing usage is reported as zero. Both require a valid `memory.stat`.
    pub fn memswap_v2(&self) -> Result<MemSwap> {
        if !self.v2 {
            return Err(Error::new(CgroupVersion));
        }
        let mut reader = self.reader();
        let limit = reader.limit("memory.swap.max")?;
        let usage = reader
            .optional_at_v2_root(self.read_value("memory.swap.current", str::parse::<u64>))?;
        Ok(MemSwap {
            fail_cnt: optional_read(self.read_raw_value("memory.swap.events", parse_swap_events))?,
            limit_in_bytes: limit.unwrap_or(MaxValue::Max).to_i64(),
            usage_in_bytes: usage.unwrap_or(0),
            max_usage_in_bytes: optional_read(
                self.read_value("memory.swap.peak", str::parse::<u64>),
            )?,
        })
    }

    /// Read combined memory and swap on v1, or swap alone on v2.
    pub fn memswap(&self) -> Result<MemSwap> {
        if self.v2 {
            return self.memswap_v2();
        }
        Ok(MemSwap {
            fail_cnt: self.read_value("memory.memsw.failcnt", str::parse::<u64>)?,
            limit_in_bytes: self.read_value("memory.memsw.limit_in_bytes", str::parse::<i64>)?,
            usage_in_bytes: self.read_value("memory.memsw.usage_in_bytes", str::parse::<u64>)?,
            max_usage_in_bytes: self
                .read_value("memory.memsw.max_usage_in_bytes", str::parse::<u64>)?,
        })
    }

    /// Reset the fail counter
    pub fn reset_fail_count(&self) -> Result<()> {
        self.write_value("memory.failcnt", "0")
    }

    /// Reset the kernel memory fail counter
    pub fn reset_kmem_fail_count(&self) -> Result<()> {
        // Ignore kmem because there is no kmem in cgroup v2
        if self.v2 {
            return Ok(());
        }

        self.write_value("memory.kmem.failcnt", "0")
    }

    /// Reset the TCP related fail counter
    pub fn reset_tcp_fail_count(&self) -> Result<()> {
        // Ignore kmem because there is no kmem in cgroup v2
        if self.v2 {
            return Ok(());
        }

        self.write_value("memory.kmem.tcp.failcnt", "0")
    }

    /// Reset the memory+swap fail counter
    pub fn reset_memswap_fail_count(&self) -> Result<()> {
        self.write_value("memory.memsw.failcnt", "0")
    }

    /// Reset the max memory usage recorded
    pub fn reset_max_usage(&self) -> Result<()> {
        self.write_value("memory.max_usage_in_bytes", "0")
    }

    /// Set the memory usage limit of the control group, in bytes.
    pub fn set_limit(&self, limit: i64) -> Result<()> {
        let mut file_name = "memory.limit_in_bytes";
        let mut limit_str = limit.to_string();
        if self.v2 {
            file_name = "memory.max";
            if limit == -1 {
                limit_str = "max".to_string();
            }
        }
        self.write_value(file_name, &limit_str)
    }

    /// Set the kernel memory limit of the control group, in bytes.
    ///
    /// On v1, warn and continue if the kernel omits the deprecated limit
    /// file in an existing cgroup or rejects the write with `EOPNOTSUPP`.
    /// A missing cgroup and permission errors still fail. On v2 this is a no-op.
    pub fn set_kmem_limit(&self, limit: i64) -> Result<()> {
        if self.v2 {
            return Ok(());
        }
        let name = "memory.kmem.limit_in_bytes";
        if let Err(error) = self.write_value_with_create(name, &limit.to_string(), false) {
            match error
                .source()
                .and_then(|cause| cause.downcast_ref::<WriteFileError>())
            {
                Some(WriteFileError::Open { cause, .. })
                    if cause.kind() == std::io::ErrorKind::NotFound && self.path.is_dir() => {}
                Some(WriteFileError::Write { cause, .. })
                    if cause.raw_os_error() == Some(libc::EOPNOTSUPP) => {}
                _ => return Err(error),
            }
            warn!("{name} is unsupported by the kernel");
        }
        Ok(())
    }

    /// Set the memory+swap limit of the control group, in bytes.
    pub fn set_memswap_limit(&self, limit: i64) -> Result<()> {
        let mut file_name = "memory.memsw.limit_in_bytes";
        let mut limit_str = limit.to_string();
        if self.v2 {
            file_name = "memory.swap.max";
            if limit == -1 {
                limit_str = "max".to_string();
            }
        }
        self.write_value(file_name, &limit_str)
    }

    /// Set how much kernel memory can be used for TCP-related buffers by the control group.
    pub fn set_tcp_limit(&self, limit: i64) -> Result<()> {
        // Ignore kmem because there is no kmem in cgroup v2
        if self.v2 {
            return Ok(());
        }

        self.write_value("memory.kmem.tcp.limit_in_bytes", &limit.to_string())
    }

    /// Set the soft limit of the control group, in bytes.
    ///
    /// On v1, `-1` removes the soft limit. On v2, this sets `memory.low`
    /// protection in bytes. Use zero to disable protection. An unlimited
    /// soft limit (`-1`) returns [`ErrorKind::CgroupVersion`] before writing.
    pub fn set_soft_limit(&self, limit: i64) -> Result<()> {
        if self.v2 {
            validate_v2_soft_limit(Some(limit))?;
            return self.write_value("memory.low", &limit.to_string());
        }
        self.write_value("memory.soft_limit_in_bytes", &limit.to_string())
    }

    /// Set how likely the kernel is to swap out parts of the address space used by the control
    /// group.
    ///
    /// Note that a value of zero does not imply that the process will not be swapped out.
    /// Returns [`ErrorKind::CgroupVersion`] on cgroup v2, which has no
    /// per-cgroup swappiness setting. No file is written in that case.
    pub fn set_swappiness(&self, swp: u64) -> Result<()> {
        if self.v2 {
            return Err(Error::new(CgroupVersion));
        }
        let file_name = "memory.swappiness";

        self.write_value(file_name, &swp.to_string())
    }

    pub fn disable_oom_killer(&self) -> Result<()> {
        if self.v2 {
            Err(Error::new(CgroupVersion))
        } else {
            self.write_value("memory.oom_control", "1")
        }
    }

    pub fn register_oom_event(&self, key: &str) -> Result<Receiver<String>> {
        if self.v2 {
            events::notify_on_oom_v2(key, self.get_path())
        } else {
            events::notify_on_oom_v1(key, self.get_path())
        }
    }
}

impl ControllIdentifier for MemController {
    fn controller_type() -> Controllers {
        Controllers::Mem
    }
}

impl CustomizedAttribute for MemController {}

impl<'a> From<&'a Subsystem> for &'a MemController {
    fn from(sub: &'a Subsystem) -> &'a MemController {
        unsafe {
            match sub {
                Subsystem::Mem(c) => c,
                _ => {
                    assert_eq!(1, 0);
                    let v = std::mem::MaybeUninit::uninit();
                    v.assume_init()
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::fs::error::{Error, ErrorKind, ReadFileError, WriteFileError};
    use crate::fs::memory::{
        parse_memory_stat, parse_numa_stat, parse_oom_control, InvalidMemoryLimits,
        KeyedParseError, MemController, MemoryStat, NumaStat, OomControl,
    };
    use crate::fs::{Controller, Resources};
    use crate::tests::TestDir;
    use std::error::Error as _;
    use std::fs;
    use std::path::{Path, PathBuf};

    fn memory_fixture(
        version: crate::core::CgroupVersion,
    ) -> (crate::tests::TopologyFixture, crate::fs::Cgroup) {
        use crate::core::CgroupPath;
        use crate::fs::{hierarchies, Cgroup};

        let fixture = crate::tests::topology_fixture(version, "memory");
        let cgroup = Cgroup::load(
            hierarchies::from_topology(fixture.topology.clone()),
            CgroupPath::root(),
        );
        let controller: &MemController = cgroup.controller_of().unwrap();
        std::fs::create_dir_all(controller.path()).unwrap();
        (fixture, cgroup)
    }

    #[test]
    fn test_swappiness_v2_setter_rejects_without_changing_swap_limit() {
        use crate::core::CgroupVersion;
        use std::fs;

        let (_fixture, cgroup) = memory_fixture(CgroupVersion::V2);
        let controller: &MemController = cgroup.controller_of().unwrap();
        let swap_path = controller.path().join("memory.swap.max");
        fs::write(&swap_path, "1048576").unwrap();

        let error = controller.set_swappiness(60).unwrap_err();
        assert_eq!(error.kind(), &ErrorKind::CgroupVersion);
        assert_eq!(fs::read_to_string(&swap_path).unwrap(), "1048576");
        assert!(!controller.path().join("memory.swappiness").exists());
    }

    #[test]
    fn test_swappiness_v2_apply_rejects_before_memory_writes() {
        use crate::core::CgroupVersion;
        use std::fs;

        let (_fixture, cgroup) = memory_fixture(CgroupVersion::V2);
        let controller: &MemController = cgroup.controller_of().unwrap();
        let memory_path = controller.path().join("memory.max");
        let swap_path = controller.path().join("memory.swap.max");
        fs::write(&memory_path, "65536").unwrap();
        fs::write(&swap_path, "1048576").unwrap();
        let mut resources = Resources::default();
        resources.memory.memory_hard_limit = Some(4096);
        resources.memory.memory_swap_limit = Some(8192);
        resources.memory.swappiness = Some(60);

        for error in [
            controller.apply(&resources).unwrap_err(),
            cgroup.apply(&resources).unwrap_err(),
        ] {
            assert_eq!(error.kind(), &ErrorKind::CgroupVersion);
            assert_eq!(fs::read_to_string(&memory_path).unwrap(), "65536");
            assert_eq!(fs::read_to_string(&swap_path).unwrap(), "1048576");
            assert!(!controller.path().join("memory.swappiness").exists());
        }

        resources.memory.swappiness = None;
        cgroup.apply(&resources).unwrap();
        assert_eq!(fs::read_to_string(memory_path).unwrap(), "4096");
        assert_eq!(fs::read_to_string(swap_path).unwrap(), "8192");
    }

    #[test]
    fn test_unlimited_soft_limit_is_v1_only() {
        use crate::core::CgroupVersion;

        let (_fixture, cgroup) = memory_fixture(CgroupVersion::V2);
        let controller: &MemController = cgroup.controller_of().unwrap();
        let hard = controller.path().join("memory.max");
        let low = controller.path().join("memory.low");
        fs::write(&hard, "8192").unwrap();
        fs::write(&low, "1024").unwrap();
        let mut resources = Resources::default();
        resources.memory.memory_hard_limit = Some(4096);
        resources.memory.memory_soft_limit = Some(-1);
        for error in [
            controller.set_soft_limit(-1).unwrap_err(),
            controller.apply(&resources).unwrap_err(),
            cgroup.apply(&resources).unwrap_err(),
        ] {
            assert_eq!(error.kind(), &ErrorKind::CgroupVersion);
        }
        assert_eq!(fs::read_to_string(&hard).unwrap(), "8192");
        assert_eq!(fs::read_to_string(&low).unwrap(), "1024");
        resources.memory.memory_soft_limit = Some(0);
        cgroup.apply(&resources).unwrap();
        assert_eq!(fs::read_to_string(low).unwrap(), "0");

        let (_fixture, v1) = memory_fixture(CgroupVersion::V1);
        let controller: &MemController = v1.controller_of().unwrap();
        resources.memory.memory_soft_limit = Some(-1);
        v1.apply(&resources).unwrap();
        assert_eq!(
            fs::read_to_string(controller.path().join("memory.soft_limit_in_bytes")).unwrap(),
            "-1"
        );
    }

    #[test]
    fn test_v1_kmem_limit_skips_only_a_missing_control() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TestDir::new("kmem-limit");
        let child = dir.join("child");
        fs::create_dir(&child).unwrap();
        let controller = MemController::new(child.clone(), dir.to_path_buf(), false);
        let kmem = child.join("memory.kmem.limit_in_bytes");
        let hard = child.join("memory.limit_in_bytes");
        let swappiness = child.join("memory.swappiness");
        fs::write(&hard, "8192").unwrap();
        fs::write(&swappiness, "60").unwrap();
        let mut resources = Resources::default();
        resources.memory.memory_hard_limit = Some(4096);
        resources.memory.kernel_memory_limit = Some(4096);
        resources.memory.swappiness = Some(70);
        // A read-only directory still allows writes to its existing files.
        fs::set_permissions(&child, fs::Permissions::from_mode(0o555)).unwrap();
        let result = controller.apply(&resources);
        fs::set_permissions(&child, fs::Permissions::from_mode(0o755)).unwrap();
        result.unwrap();
        assert!(!kmem.try_exists().unwrap());
        assert_eq!(fs::read_to_string(hard).unwrap(), "4096");
        assert_eq!(fs::read_to_string(swappiness).unwrap(), "70");

        fs::write(&kmem, "16384").unwrap();
        controller.set_kmem_limit(4096).unwrap();
        assert_eq!(fs::read_to_string(&kmem).unwrap(), "4096");
        // The privileged guest runner can bypass file mode bits.
        if unsafe { libc::geteuid() } != 0 {
            fs::set_permissions(&kmem, fs::Permissions::from_mode(0o444)).unwrap();
            let error = controller.set_kmem_limit(8192).unwrap_err();
            assert_eq!(error.io_error().unwrap().raw_os_error(), Some(libc::EACCES));
            assert_eq!(fs::read_to_string(&kmem).unwrap(), "4096");
        }
        fs::remove_file(&kmem).unwrap();
        fs::create_dir(&kmem).unwrap();
        let error = controller.set_kmem_limit(4096).unwrap_err();
        assert_eq!(error.io_error().unwrap().raw_os_error(), Some(libc::EISDIR));
        fs::remove_dir_all(child).unwrap();
        let error = controller.set_kmem_limit(4096).unwrap_err();
        assert_eq!(
            error.kind(),
            &ErrorKind::WriteFailed("memory.kmem.limit_in_bytes".into(), "4096".into())
        );
        assert!(matches!(
            error.source().unwrap().downcast_ref::<WriteFileError>(),
            Some(WriteFileError::Open { path, cause })
                if path == &kmem && cause.raw_os_error() == Some(libc::ENOENT)
        ));
    }

    #[test]
    fn test_swappiness_v1_setter_and_apply_use_swappiness_file() {
        use crate::core::CgroupVersion;
        use std::fs;

        let (_fixture, cgroup) = memory_fixture(CgroupVersion::V1);
        let controller: &MemController = cgroup.controller_of().unwrap();
        let path = controller.path().join("memory.swappiness");
        controller.set_swappiness(60).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "60");

        let mut resources = Resources::default();
        resources.memory.swappiness = Some(75);
        controller.apply(&resources).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "75");
        cgroup.apply(&resources).unwrap();
        assert_eq!(fs::read_to_string(path).unwrap(), "75");
        assert!(!controller.path().join("memory.swap.max").exists());
    }

    static GOOD_VALUE: &str = "\
total=51189 N0=51189 N1=123
file=50175 N0=50175 N1=123
anon=1014 N0=1014 N1=123
unevictable=0 N0=0 N1=123
hierarchical_total=1628573 N0=1628573 N1=123
hierarchical_file=858151 N0=858151 N1=123
hierarchical_anon=770402 N0=770402 N1=123
hierarchical_unevictable=20 N0=20 N1=123
";

    static GOOD_VALUE_NON_HIERARCHICAL: &str = "\
total=51189 N0=51189 N1=123
file=50175 N0=50175 N1=123
anon=1014 N0=1014 N1=123
unevictable=0 N0=0 N1=123
";

    static GOOD_OOMCONTROL_VAL_1: &str = "\
oom_kill_disable 0
oom_kill 1337
";

    static GOOD_OOMCONTROL_VAL_2: &str = "\
oom_kill_disable 0
under_oom 1
";

    static GOOD_OOMCONTROL_VAL_3: &str = "\
oom_kill_disable 0
under_oom 1
oom_kill 1337
";

    static GOOD_MEMORYSTAT_VAL: &str = "\
cache 178880512
rss 4206592
rss_huge 0
shmem 106496
mapped_file 7491584
dirty 114688
writeback 49152
swap 0
pgpgin 213928
pgpgout 169220
pgfault 87064
pgmajfault 202
inactive_anon 0
active_anon 4153344
inactive_file 84779008
active_file 94273536
unevictable 0
hierarchical_memory_limit 9223372036854771712
hierarchical_memsw_limit 9223372036854771712
total_cache 4200333312
total_rss 2927677440
total_rss_huge 0
total_shmem 590061568
total_mapped_file 1086164992
total_dirty 1769472
total_writeback 602112
total_swap 0
total_pgpgin 5267326291
total_pgpgout 5265586647
total_pgfault 9947902469
total_pgmajfault 25132
total_inactive_anon 585981952
total_active_anon 2928996352
total_inactive_file 1272135680
total_active_file 2338816000
total_unevictable 81920
";

    #[test]
    fn test_parse_numa_stat() {
        let ok = parse_numa_stat(GOOD_VALUE).unwrap();
        assert_eq!(
            ok,
            NumaStat {
                total_pages: 51189,
                total_pages_per_node: vec![51189, 123],
                file_pages: 50175,
                file_pages_per_node: vec![50175, 123],
                anon_pages: 1014,
                anon_pages_per_node: vec![1014, 123],
                unevictable_pages: 0,
                unevictable_pages_per_node: vec![0, 123],

                hierarchical_total_pages: 1628573,
                hierarchical_total_pages_per_node: vec![1628573, 123],
                hierarchical_file_pages: 858151,
                hierarchical_file_pages_per_node: vec![858151, 123],
                hierarchical_anon_pages: 770402,
                hierarchical_anon_pages_per_node: vec![770402, 123],
                hierarchical_unevictable_pages: 20,
                hierarchical_unevictable_pages_per_node: vec![20, 123],
            }
        );
        let ok = parse_numa_stat(GOOD_VALUE_NON_HIERARCHICAL).unwrap();
        assert_eq!(
            ok,
            NumaStat {
                total_pages: 51189,
                total_pages_per_node: vec![51189, 123],
                file_pages: 50175,
                file_pages_per_node: vec![50175, 123],
                anon_pages: 1014,
                anon_pages_per_node: vec![1014, 123],
                unevictable_pages: 0,
                unevictable_pages_per_node: vec![0, 123],

                hierarchical_total_pages: 0,
                hierarchical_total_pages_per_node: vec![],
                hierarchical_file_pages: 0,
                hierarchical_file_pages_per_node: vec![],
                hierarchical_anon_pages: 0,
                hierarchical_anon_pages_per_node: vec![],
                hierarchical_unevictable_pages: 0,
                hierarchical_unevictable_pages_per_node: vec![],
            }
        );
    }

    #[test]
    fn test_parse_numa_stat_rejects_incomplete_or_malformed_input() {
        let truncated = GOOD_VALUE.lines().take(7).collect::<Vec<_>>().join("\n");
        let error = parse_numa_stat(&truncated).unwrap_err();
        assert_eq!(error.line, 8);
        assert!(error.rule.contains("hierarchical_unevictable"));

        for (old, new, line, rule) in [
            ("file=50175", "file=invalid", 2, "page total"),
            ("N0=1014", "N0", 3, "N<node>"),
            ("N0=1014", "N1=1014", 3, "duplicate NUMA node"),
            ("N0=1014", "N2=1014", 3, "node IDs or order"),
        ] {
            let input = GOOD_VALUE.replacen(old, new, 1);
            let error = parse_numa_stat(&input).unwrap_err();
            assert_eq!(error.line, line);
            assert_eq!(error.input, input.lines().nth(line - 1).unwrap());
            assert!(error.rule.contains(rule));
        }
    }

    #[test]
    fn test_parse_oom_control() {
        let empty = parse_oom_control("").unwrap_err();
        assert_eq!(empty.line, 1);
        assert!(empty.rule.contains("oom_kill_disable"));
        let missing = parse_oom_control(GOOD_OOMCONTROL_VAL_1).unwrap_err();
        assert_eq!(missing.line, 3);
        assert!(missing.rule.contains("under_oom"));
        let ok = parse_oom_control(GOOD_OOMCONTROL_VAL_2).unwrap();
        assert_eq!(
            ok,
            OomControl {
                oom_kill_disable: false,
                under_oom: true,
                oom_kill: 0,
            }
        );

        for malformed in [
            "oom_kill_disable invalid\nunder_oom 0\n",
            "oom_kill_disable 0\nunder_oom\n",
            "oom_kill_disable 0\nunder_oom 2\n",
        ] {
            let error = parse_oom_control(malformed).unwrap_err();
            assert_eq!(error.input, malformed.lines().nth(error.line - 1).unwrap());
            assert!(!error.rule.is_empty());
        }
        let ok = parse_oom_control(GOOD_OOMCONTROL_VAL_3).unwrap();
        assert_eq!(
            ok,
            OomControl {
                oom_kill_disable: false,
                under_oom: true,
                oom_kill: 1337,
            }
        );
    }

    #[test]
    fn test_parse_memory_stat() {
        let ok = parse_memory_stat(GOOD_MEMORYSTAT_VAL).unwrap();
        let raw = ok.raw.clone();
        assert_eq!(
            ok,
            MemoryStat {
                cache: 178880512,
                rss: 4206592,
                rss_huge: 0,
                shmem: 106496,
                mapped_file: 7491584,
                dirty: 114688,
                writeback: 49152,
                swap: 0,
                pgpgin: 213928,
                pgpgout: 169220,
                pgfault: 87064,
                pgmajfault: 202,
                inactive_anon: 0,
                active_anon: 4153344,
                inactive_file: 84779008,
                active_file: 94273536,
                unevictable: 0,
                hierarchical_memory_limit: 9223372036854771712,
                hierarchical_memsw_limit: 9223372036854771712,
                total_cache: 4200333312,
                total_rss: 2927677440,
                total_rss_huge: 0,
                total_shmem: 590061568,
                total_mapped_file: 1086164992,
                total_dirty: 1769472,
                total_writeback: 602112,
                total_swap: 0,
                total_pgpgin: 5267326291,
                total_pgpgout: 5265586647,
                total_pgfault: 9947902469,
                total_pgmajfault: 25132,
                total_inactive_anon: 585981952,
                total_active_anon: 2928996352,
                total_inactive_file: 1272135680,
                total_active_file: 2338816000,
                total_unevictable: 81920,
                raw,
            }
        );
    }

    #[test]
    fn test_parse_memory_stat_rejects_incomplete_or_malformed_records() {
        for malformed in ["", "cache\n", "cache invalid\n", "cache 1 extra\n"] {
            let error = parse_memory_stat(malformed).unwrap_err();
            assert_eq!(error.line, 1);
            assert_eq!(error.input, malformed.trim_end());
            assert!(!error.rule.is_empty());
        }
        let duplicate = parse_memory_stat("cache 1\ncache 2\n").unwrap_err();
        assert_eq!(duplicate.line, 2);
        assert_eq!(duplicate.input, "cache 2");
        assert!(duplicate.rule.contains("duplicate"));
    }

    #[test]
    fn test_disable_oom_killer_v2() {
        // memory.oom_control does not exist in cgroup v2, so this must fail
        // cleanly instead of trying to write a non-existent file.
        let c = MemController::new(
            PathBuf::from("/sys/fs/cgroup/does-not-exist"),
            PathBuf::from("/sys/fs/cgroup"),
            true,
        );
        assert_eq!(
            c.disable_oom_killer().unwrap_err().kind(),
            &ErrorKind::CgroupVersion
        );
    }

    #[test]
    fn test_v2_root_requires_memory_stat_for_missing_controls() {
        use crate::core::CgroupVersion;
        use crate::fs::MaxValue;

        let (_fixture, root) = memory_fixture(CgroupVersion::V2);
        let controller: &MemController = root.controller_of().unwrap();
        let path = controller.path();
        let stat = path.join("memory.stat");
        for error in [
            controller.memory_stat().unwrap_err(),
            controller.get_mem().unwrap_err(),
            controller.memswap().unwrap_err(),
        ] {
            assert!(error.is_not_found());
            assert_eq!(
                error.kind(),
                &ErrorKind::ReadFailed(stat.display().to_string())
            );
        }
        fs::write(&stat, "anon bad\n").unwrap();
        for error in [
            controller.memory_stat().unwrap_err(),
            controller.get_mem().unwrap_err(),
            controller.memswap().unwrap_err(),
        ] {
            assert_eq!(error.kind(), &ErrorKind::ParseError);
        }

        fs::write(&stat, "anon 1024\nfile 2048\n").unwrap();
        assert_eq!(controller.get_mem().unwrap(), super::SetMemory::default());
        let stats = controller.clone().memory_stat().unwrap();
        assert_eq!(stats.stat.raw["anon"], 1024);
        assert_eq!(stats.limit_in_bytes, -1);
        assert_eq!(stats.soft_limit_in_bytes, 0);
        assert_eq!(stats.usage_in_bytes, 0);
        let swap = controller.memswap().unwrap();
        assert_eq!(swap.limit_in_bytes, -1);
        assert_eq!(swap.usage_in_bytes, 0);

        // A mounted subtree can expose real values at its visible root.
        fs::write(path.join("memory.max"), "8192\n").unwrap();
        fs::write(path.join("memory.current"), "4096\n").unwrap();
        assert_eq!(
            controller.get_mem().unwrap().max,
            Some(MaxValue::Value(8192))
        );
        let stats = controller.memory_stat().unwrap();
        assert_eq!(stats.limit_in_bytes, 8192);
        assert_eq!(stats.usage_in_bytes, 4096);
    }

    #[test]
    fn test_v2_root_propagates_malformed_and_unreadable_values() {
        let dir = crate::tests::TestDir::new("memory-v2-root");
        let controller = MemController::new(dir.to_path_buf(), dir.to_path_buf(), true);
        fs::write(dir.join("memory.stat"), "anon 42\n").unwrap();
        for name in [
            "memory.high",
            "memory.low",
            "memory.max",
            "memory.min",
            "memory.current",
        ] {
            let path = dir.join(name);
            fs::write(&path, "bad\n").unwrap();
            let read_error = || match name {
                "memory.high" | "memory.min" => {
                    controller.memory_stat().unwrap();
                    controller.get_mem().unwrap_err()
                }
                _ => controller.memory_stat().unwrap_err(),
            };
            assert_eq!(read_error().kind(), &ErrorKind::ParseError);
            if matches!(name, "memory.max" | "memory.low") {
                assert_eq!(
                    controller.get_mem().unwrap_err().kind(),
                    &ErrorKind::ParseError
                );
            }
            fs::remove_file(&path).unwrap();
            fs::create_dir(&path).unwrap();
            let error = read_error();
            assert_eq!(error.io_error().unwrap().raw_os_error(), Some(libc::EISDIR));
            assert_eq!(
                error.kind(),
                &ErrorKind::ReadFailed(path.display().to_string())
            );
            fs::remove_dir(path).unwrap();
        }
    }

    #[test]
    fn test_v2_child_requires_controls_and_current() {
        use crate::core::{CgroupPath, CgroupVersion};
        use crate::fs::{hierarchies, Cgroup};

        let fixture = crate::tests::topology_fixture(CgroupVersion::V2, "memory");
        let group = Cgroup::load(
            hierarchies::from_topology(fixture.topology.clone()),
            CgroupPath::new("child").unwrap(),
        );
        let controller: &MemController = group.controller_of().unwrap();
        let dir = controller.path();
        fs::create_dir(dir).unwrap();
        fs::write(dir.join("memory.stat"), "anon 42\n").unwrap();
        let controls = [
            "memory.high",
            "memory.low",
            "memory.max",
            "memory.min",
            "memory.current",
        ];
        let swap = ["memory.swap.max", "memory.swap.current"];
        for name in controls.iter().chain(&swap) {
            fs::write(dir.join(name), "0\n").unwrap();
        }
        for name in controls {
            let path = dir.join(name);
            fs::remove_file(&path).unwrap();
            if matches!(name, "memory.high" | "memory.min") {
                controller.memory_stat().unwrap();
            } else {
                let error = controller.memory_stat().unwrap_err();
                assert!(error.is_not_found());
                assert_eq!(
                    error.kind(),
                    &ErrorKind::ReadFailed(path.display().to_string())
                );
            }
            if name != "memory.current" {
                assert!(controller.get_mem().unwrap_err().is_not_found());
            }
            fs::write(path, "0\n").unwrap();
        }
        controller.memory_stat().unwrap();
        for name in swap {
            fs::remove_file(dir.join(name)).unwrap();
            let error = controller.memswap().unwrap_err();
            assert!(error.is_not_found());
            assert_eq!(
                error.kind(),
                &ErrorKind::ReadFailed(dir.join(name).display().to_string())
            );
            fs::write(dir.join(name), "0\n").unwrap();
        }
        controller.memswap().unwrap();
    }

    #[test]
    fn test_memory_v2_defaults_only_missing_optional_files() {
        let fixture = TestDir::new("memory-stat");
        let path = fixture.path().to_path_buf();
        for (file, value) in [
            ("memory.high", "max\n"),
            ("memory.low", "0\n"),
            ("memory.max", "max\n"),
            ("memory.min", "0\n"),
            ("memory.current", "42\n"),
            ("memory.stat", "anon 42\n"),
        ] {
            fs::write(path.join(file), value).unwrap();
        }
        let controller = MemController::new(path.clone(), path.clone(), true);

        let stats = controller.memory_stat().unwrap();
        assert_eq!(stats.usage_in_bytes, 42);
        assert_eq!(stats.max_usage_in_bytes, 0);
        assert_eq!(stats.swappiness, 0);

        fs::write(path.join("memory.swap.current"), "8192").unwrap();
        assert_eq!(controller.memory_stat().unwrap().swappiness, 0);
        fs::write(path.join("memory.swap.max"), "max").unwrap();
        assert_eq!(controller.memswap().unwrap().usage_in_bytes, 8192);
        fs::write(path.join("memory.swap.current"), "malformed").unwrap();
        assert_eq!(controller.memory_stat().unwrap().swappiness, 0);

        fs::write(path.join("memory.peak"), "invalid\n").unwrap();
        assert_eq!(
            controller.memory_stat().unwrap_err().kind(),
            &ErrorKind::ParseError
        );
        fs::remove_file(path.join("memory.peak")).unwrap();

        fs::write(path.join("memory.max"), "invalid\n").unwrap();
        assert_eq!(
            controller.memory_stat().unwrap_err().kind(),
            &ErrorKind::ParseError
        );
    }

    #[test]
    fn test_memory_v1_propagates_parser_errors() {
        let fixture = TestDir::new("memory-stat-v1");
        let path = fixture.path().to_path_buf();
        for (file, value) in [
            ("memory.failcnt", "0\n"),
            ("memory.limit_in_bytes", "-1\n"),
            ("memory.usage_in_bytes", "0\n"),
            ("memory.max_usage_in_bytes", "0\n"),
            ("memory.oom_control", GOOD_OOMCONTROL_VAL_3),
            ("memory.soft_limit_in_bytes", "0\n"),
            ("memory.stat", "cache 0\n"),
            ("memory.use_hierarchy", "1\n"),
            ("memory.numa_stat", GOOD_VALUE),
        ] {
            fs::write(path.join(file), value).unwrap();
        }
        let controller = MemController::new(path.clone(), path.clone(), false);
        controller.memory_stat().unwrap();

        for (file, malformed, valid, line) in [
            (
                "memory.oom_control",
                "oom_kill_disable 0\nunder_oom invalid\n",
                GOOD_OOMCONTROL_VAL_3,
                2,
            ),
            (
                "memory.numa_stat",
                "total=0 N0=0\nfile=invalid N0=0\nanon=0 N0=0\nunevictable=0 N0=0\n",
                GOOD_VALUE,
                2,
            ),
            ("memory.stat", "cache 12\n  rss invalid  \n", "cache 0\n", 2),
        ] {
            fs::write(path.join(file), malformed).unwrap();
            let error = controller.memory_stat().unwrap_err();
            let cause = keyed_error(&error, &path.join(file), malformed);
            assert_eq!(cause.line, line);
            assert_eq!(cause.input, malformed.lines().nth(line - 1).unwrap());
            assert!(cause.source().unwrap().is::<std::num::ParseIntError>());

            fs::write(path.join(file), valid).unwrap();
        }
    }

    #[test]
    fn v1_limit_pairs_validate_before_writes_and_keep_the_first_write_on_failure() {
        let dir = TestDir::new("memory-v1-pair");
        let memory = dir.join("memory.limit_in_bytes");
        let memsw = dir.join("memory.memsw.limit_in_bytes");
        let controller = MemController::new(dir.to_path_buf(), dir.to_path_buf(), false);
        let mut resources = Resources::default();
        resources.memory.memory_soft_limit = Some(1024);
        fs::write(&memory, "8192").unwrap();
        fs::write(&memsw, "8192").unwrap();
        for (hard, combined) in [(8192, 4096), (-1, 8192), (-2, -1), (0, -2)] {
            resources.memory.memory_hard_limit = Some(hard);
            resources.memory.memory_swap_limit = Some(combined);
            let error = controller.apply(&resources).unwrap_err();
            assert_eq!(error.kind(), &ErrorKind::InvalidOperation);
            let limits = error
                .source()
                .unwrap()
                .downcast_ref::<InvalidMemoryLimits>()
                .unwrap();
            assert_eq!((limits.memory, limits.memsw), (hard, combined));
            assert_eq!(fs::read_to_string(&memory).unwrap(), "8192");
            assert_eq!(fs::read_to_string(&memsw).unwrap(), "8192");
        }

        resources.memory.memory_hard_limit = Some(4096);
        resources.memory.memory_swap_limit = Some(4096);
        fs::write(&memory, "bad\n").unwrap();
        let error = controller.apply(&resources).unwrap_err();
        assert!(
            matches!(error.source().unwrap().downcast_ref::<ReadFileError>(),
            Some(ReadFileError::Parse { path, input, .. }) if path == &memory && input == "bad\n")
        );
        assert_eq!(fs::read_to_string(&memsw).unwrap(), "8192");

        // Make just the memsw write fail. A raise must stop before the
        // memory write, whereas a shrink must already have lowered memory.
        fs::remove_file(&memsw).unwrap();
        fs::create_dir(&memsw).unwrap();
        for (old, new, expected) in [
            (4096, 8192, 4096),
            (8192, 4096, 4096),
            (9_223_372_036_854_771_712_i64, 4096, 4096), // Unlimited on 64-bit with 4 KiB pages.
            (-1, 4096, 4096),
            (4096, -1, 4096),
        ] {
            fs::write(&memory, old.to_string()).unwrap();
            resources.memory.memory_hard_limit = Some(new);
            resources.memory.memory_swap_limit = Some(new);
            let error = controller.apply(&resources).unwrap_err();
            let cause = error
                .source()
                .unwrap()
                .downcast_ref::<WriteFileError>()
                .unwrap();
            assert_eq!(cause.path(), memsw);
            assert_eq!(cause.io_error().raw_os_error(), Some(libc::EISDIR));
            assert_eq!(fs::read_to_string(&memory).unwrap(), expected.to_string());
        }
        assert!(!dir.join("memory.soft_limit_in_bytes").exists());
    }

    #[test]
    fn single_v1_limits_and_independent_v2_limits_do_not_require_a_pair() {
        let dir = TestDir::new("memory-independent");
        let mut resources = Resources::default();
        let v1 = MemController::new(dir.to_path_buf(), dir.to_path_buf(), false);
        resources.memory.memory_swap_limit = Some(-1);
        v1.apply(&resources).unwrap();
        assert_eq!(
            fs::read_to_string(dir.join("memory.memsw.limit_in_bytes")).unwrap(),
            "-1"
        );
        assert!(!dir.join("memory.limit_in_bytes").exists());
        resources.memory.memory_swap_limit = None;
        resources.memory.memory_hard_limit = Some(0);
        v1.apply(&resources).unwrap();
        assert_eq!(
            fs::read_to_string(dir.join("memory.limit_in_bytes")).unwrap(),
            "0"
        );

        let v2 = MemController::new(dir.to_path_buf(), dir.to_path_buf(), true);
        resources.memory.memory_hard_limit = Some(-1);
        resources.memory.memory_swap_limit = Some(0);
        v2.apply(&resources).unwrap();
        assert_eq!(fs::read_to_string(dir.join("memory.max")).unwrap(), "max");
        assert_eq!(
            fs::read_to_string(dir.join("memory.swap.max")).unwrap(),
            "0"
        );
    }

    fn keyed_error<'a>(error: &'a Error, target: &Path, raw: &str) -> &'a KeyedParseError {
        assert_eq!(error.kind(), &ErrorKind::ParseError);
        let context = error
            .source()
            .unwrap()
            .downcast_ref::<ReadFileError>()
            .unwrap();
        let ReadFileError::Parse { path, input, cause } = context else {
            panic!("expected a parse error, got {:?}", context);
        };
        assert_eq!(path, target);
        assert_eq!(input, raw);
        cause.downcast_ref().unwrap()
    }

    #[test]
    fn swap_events_require_complete_unsigned_records() {
        let dir = TestDir::new("memory-swap-events");
        let controller = MemController::new(dir.to_path_buf(), dir.to_path_buf(), true);
        let events = dir.join("memory.swap.events");
        fs::write(dir.join("memory.swap.max"), "max\n").unwrap();
        fs::write(dir.join("memory.swap.current"), "4096\n").unwrap();
        let stats = controller.memswap().unwrap();
        assert_eq!(stats.fail_cnt, 0);
        assert_eq!(stats.max_usage_in_bytes, 0);
        assert_eq!(stats.usage_in_bytes, 4096);
        assert_eq!(stats.limit_in_bytes, -1);

        for (raw, line, rule) in [
            ("", 1, "counter"),
            ("high 1\nmax 2\n", 3, "fail"),
            ("fail -1\n", 1, "unsigned"),
            ("fail 18446744073709551616\n", 1, "unsigned"),
            ("fail 1\nmax bad\n", 2, "unsigned"),
            ("fail 0\nfail 2\n", 2, "duplicate"),
            ("fail 0\nhigh 2 extra", 2, "exactly"),
            ("\nfail 0\n", 1, "exactly"),
            ("fail 0\n\n", 2, "exactly"),
        ] {
            fs::write(&events, raw).unwrap();
            let error = controller.memswap().unwrap_err();
            let cause = keyed_error(&error, &events, raw);
            assert_eq!(cause.line, line);
            assert!(cause.rule.contains(rule), "{:?}", cause);
        }
        fs::write(&events, "extra 7\nfail\t18446744073709551615\n").unwrap();
        assert_eq!(controller.memswap_v2().unwrap().fail_cnt, u64::MAX);

        fs::remove_file(&events).unwrap();
        fs::create_dir(&events).unwrap();
        let error = controller.memswap().unwrap_err();
        assert!(
            matches!(error.source().unwrap().downcast_ref::<ReadFileError>(),
            Some(ReadFileError::Read { path, cause })
            if path == &events && cause.raw_os_error() == Some(libc::EISDIR))
        );
    }

    #[test]
    fn version_specific_readers_reject_the_wrong_hierarchy_before_io() {
        let dir = TestDir::new("memory-version");
        let path = dir.join("absent");
        let v1 = MemController::new(path.clone(), path.clone(), false);
        let v2 = MemController::new(path.clone(), path, true);
        for error in [
            v2.kmem_stat().unwrap_err(),
            v2.kmem_tcp_stat().unwrap_err(),
            v1.memswap_v2().unwrap_err(),
            v1.get_mem().unwrap_err(),
        ] {
            assert_eq!(error.kind(), &ErrorKind::CgroupVersion);
        }
    }

    #[test]
    fn v1_kmem_defaults_only_missing_optional_files() {
        let dir = TestDir::new("kmem");
        let controller = MemController::new(dir.to_path_buf(), dir.to_path_buf(), false);
        for (name, value) in [
            ("failcnt", "1"),
            ("usage_in_bytes", "2"),
            ("max_usage_in_bytes", "3"),
        ] {
            fs::write(dir.join(format!("memory.kmem.{name}")), value).unwrap();
        }
        let kmem = controller.kmem_stat().unwrap();
        assert_eq!(kmem.limit_in_bytes, -1);
        assert!(kmem.slabinfo.is_empty());
        assert_eq!(kmem.usage_in_bytes, 2);
        let limit = dir.join("memory.kmem.limit_in_bytes");
        fs::write(&limit, "42\n").unwrap();
        assert_eq!(controller.kmem_stat().unwrap().limit_in_bytes, 42);
        fs::write(&limit, " bad\n").unwrap();
        let error = controller.kmem_stat().unwrap_err();
        assert!(
            matches!(error.source().unwrap().downcast_ref::<ReadFileError>(),
            Some(ReadFileError::Parse { path, input, cause })
            if path == &limit && input == " bad\n" && cause.is::<std::num::ParseIntError>())
        );
        fs::remove_file(&limit).unwrap();
        fs::create_dir(&limit).unwrap();
        let error = controller.kmem_stat().unwrap_err();
        assert_eq!(error.io_error().unwrap().raw_os_error(), Some(libc::EISDIR));
        fs::remove_file(dir.join("memory.kmem.usage_in_bytes")).unwrap();
        fs::remove_dir(&limit).unwrap();
        for (error, name) in [
            (
                controller.kmem_stat().unwrap_err(),
                "memory.kmem.usage_in_bytes",
            ),
            (
                controller.kmem_tcp_stat().unwrap_err(),
                "memory.kmem.tcp.failcnt",
            ),
            (controller.memswap().unwrap_err(), "memory.memsw.failcnt"),
        ] {
            assert!(
                matches!(error.source().unwrap().downcast_ref::<ReadFileError>(),
                Some(ReadFileError::Open { path, cause })
                if path == &dir.join(name) && cause.raw_os_error() == Some(libc::ENOENT))
            );
        }
    }
}
