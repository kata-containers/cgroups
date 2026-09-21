// Copyright (c) 2025 Ant Group
//
// SPDX-License-Identifier: Apache-2.0 or MIT
//

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use oci_spec::runtime::{LinuxCpu, LinuxMemory, LinuxPids, LinuxResources};
use zbus::zvariant::Value as ZbusValue;

use crate::core::discovery::{CgroupMembership, CgroupTopology};
use crate::core::error::CoreError;
use crate::core::CgroupPath;
use crate::oci::conv;
use crate::oci::error::{Error, Result};
use crate::oci::fs::FsManager;
use crate::systemd::props::PropertiesBuilder;
use crate::systemd::utils::expand_slice;
use crate::systemd::{
    cpu, cpuset, memory, pids, Property, SystemdClient, DEFAULT_SLICE, SCOPE_SUFFIX, SLICE_SUFFIX,
    TIMEOUT_STOP_USEC,
};
use crate::{CgroupPid, CgroupStats, FreezerState, Manager};

/// Default kernel value for cpu quota period is 100000 us (100 ms), same
/// for v1 [1] and v2 [2].
///
/// 1: https://www.kernel.org/doc/html/latest/scheduler/sched-bwc.html
/// 2: https://www.kernel.org/doc/html/latest/admin-guide/cgroup-v2.html
const DEFAULT_CPU_QUOTA_PERIOD: u64 = 100_000; // 100ms

pub struct SystemdManager<'a> {
    /// The name of slice
    slice: String,
    /// The name of unit
    unit: String,
    /// Systemd client
    systemd_client: SystemdClient<'a>,
    /// Cgroupfs manager
    fs_manager: FsManager,
}

impl SystemdManager<'_> {
    fn parse_slice_and_unit(path: &str) -> Result<(String, String)> {
        let parts: Vec<&str> = path.split(':').collect();
        if parts.len() != 3 {
            return Err(Error::InvalidArgument);
        }

        let slice = if parts[0].is_empty() {
            DEFAULT_SLICE.to_string()
        } else {
            parts[0].to_string()
        };

        let unit = new_unit_name(parts[1], parts[2]);

        Ok((slice, unit))
    }

    /// Create a new `SystemdManager` from a shared topology and systemd path.
    ///
    /// Discover the topology explicitly with [`crate::core::discovery::discover`]
    /// and share its [`Arc`] with other managers. This constructor performs no
    /// discovery and does not start the unit.
    ///
    /// # Arguments
    ///
    /// * `topology` - An already-discovered topology snapshot.
    /// * `path` - A string slice that holds the cgroup path in the format
    ///   "parent:scope_prefix:name".
    pub fn new(topology: Arc<CgroupTopology>, path: &str) -> Result<Self> {
        let (slice, unit) = Self::parse_slice_and_unit(path)?;
        let props = PropertiesBuilder::default_cgroup(&slice, &unit).build(topology.version());
        let slice_base = expand_slice(&slice)?;

        let fs_base = CgroupPath::new(&slice_base)
            .map_err(CoreError::from)?
            .join(&CgroupPath::new(&unit).map_err(CoreError::from)?);
        let fs_manager = FsManager::new(topology, fs_base)?;

        let cgroup = SystemdClient::new(&unit, props)?;

        Ok(Self {
            slice,
            unit,
            fs_manager,
            systemd_client: cgroup,
        })
    }

    /// Return the topology snapshot held by this manager.
    pub fn topology(&self) -> &Arc<CgroupTopology> {
        self.fs_manager.topology()
    }
}

impl SystemdManager<'_> {
    /// Get the slice name.
    pub fn slice(&self) -> &str {
        &self.slice
    }

    /// Get the unit name.
    pub fn unit(&self) -> &str {
        &self.unit
    }

    fn set_cpuset(&self, props: &mut Vec<Property>, linux_cpu: &LinuxCpu) -> Result<()> {
        if let Some(cpus) = linux_cpu.cpus().as_ref() {
            let (id, value) = cpuset::cpus(cpus)?;
            props.push((id, value.into()));
        }

        if let Some(mems) = linux_cpu.mems().as_ref() {
            let (id, value) = cpuset::mems(mems)?;
            props.push((id, value.into()));
        }

        Ok(())
    }

    fn set_cpu(&self, props: &mut Vec<Property>, linux_cpu: &LinuxCpu) -> Result<()> {
        if let Some(shares) = linux_cpu.shares() {
            let shares = if self.v2() {
                conv::cpu_shares_to_cgroup_v2(shares)
            } else {
                shares
            };
            let (id, value) = cpu::shares(shares, self.v2())?;
            props.push((id, value.into()));
        }

        let period = linux_cpu.period().unwrap_or(0);
        let quota = linux_cpu.quota().unwrap_or(0);

        if period != 0 {
            let (id, value) = cpu::period(period)?;
            props.push((id, value.into()));
        }

        if period != 0 || quota != 0 {
            // Corresponds to USEC_INFINITY in systemd
            let mut quota_systemd = u64::MAX;
            let mut period = period;
            if quota > 0 {
                if period == 0 {
                    period = DEFAULT_CPU_QUOTA_PERIOD;
                }
                // systemd converts CPUQuotaPerSecUSec (microseconds per
                // CPU second) to CPUQuota (integer percentage of CPU)
                // internally. This means that if a fractional percent of
                // CPU is indicated by Resources.CpuQuota, we need to round
                // up to the nearest 10ms (1% of a second) such that child
                // cgroups can set the cpu.cfs_quota_us they expect.
                quota_systemd = ((quota as u64) * s_to_us(1)) / period;
                if quota_systemd % ms_to_us(10) != 0 {
                    quota_systemd = (quota_systemd / ms_to_us(10) + 1) * ms_to_us(10);
                }
            }
            let (id, value) = cpu::quota(quota_systemd)?;
            props.push((id, value.into()));
        }

        Ok(())
    }

    fn set_memory(&self, props: &mut Vec<Property>, linux_memory: &LinuxMemory) -> Result<()> {
        let v2 = self.v2();

        let mem_limit = linux_memory.limit().unwrap_or(0);
        if mem_limit != 0 {
            let (id, value) = memory::limit(mem_limit, v2)?;
            props.push((id, value.into()));
        }

        let reservation = linux_memory.reservation().unwrap_or(0);
        if reservation != 0 && v2 {
            let (id, value) = memory::low(reservation, v2)?;
            props.push((id, value.into()));
        }

        let memswap_limit = linux_memory.swap().unwrap_or(0);
        if memswap_limit != 0 && v2 {
            let memswap_limit = conv::memory_swap_to_cgroup_v2(memswap_limit, mem_limit)?;
            let (id, value) = memory::swap(memswap_limit, v2)?;
            props.push((id, value.into()));
        }

        Ok(())
    }

    fn set_pids(&self, props: &mut Vec<Property>, linux_pids: &LinuxPids) -> Result<()> {
        let limit = linux_pids.limit();
        if limit == -1 || limit > 0 {
            let (id, value) = pids::max(limit)?;
            props.push((id, value.into()));
        }

        Ok(())
    }

    /// The systemd sends SIGTERM to processes in the unit on stop. Once a
    /// timeout occurs, SIGKILL will be sent to the processes.
    ///
    /// The item could be retrieved by:
    ///
    /// ```bash
    /// $ systemctl show <unit> -p TimeoutStopUSec
    /// ```
    pub fn set_term_timeout(&mut self, timeout_in_sec: u64) -> Result<()> {
        let timeout_in_usec = timeout_in_sec * 1_000_000;
        let prop = (TIMEOUT_STOP_USEC, ZbusValue::U64(timeout_in_usec));
        self.systemd_client.set_properties(&[prop])?;
        Ok(())
    }
}

impl Manager for SystemdManager<'_> {
    fn add_proc(&mut self, pid: CgroupPid) -> Result<()> {
        if !self.systemd_client.exists() {
            self.systemd_client.set_pid_prop(pid)?;
            self.systemd_client.start()?;
            // The fs_manager was created in load mode, which doesn't create
            // the cgroups. So we create them here.
            self.fs_manager.create_cgroups()?;
            return Ok(());
        }

        let subcgroup = self.fs_manager.subcgroup()?;
        self.systemd_client.add_process(pid, subcgroup)?;

        Ok(())
    }

    /// `add_thread()` is the same as `add_proc()`, as systemd doesn't
    /// expose an API to add a thread directly. As a result, the whole
    /// threads belonging to one process will be added to this cgroup.
    fn add_thread(&mut self, pid: CgroupPid) -> Result<()> {
        self.add_proc(pid)
    }

    fn cgroup_path(&self, subsystem: Option<&str>) -> Result<PathBuf> {
        self.fs_manager.cgroup_path(subsystem)
    }

    /// Destroy the cgroup and stop the transient unit.
    ///
    /// Please note that if the current manager is in the cgroup, the
    /// manager will be killed with SIGTERM signal. If you do not intend
    /// that, please ignore the signal and do cleanup things immediately.
    /// Systemd will forcibly terminate the process with SIGKILL after a
    /// while.
    fn destroy(&mut self) -> Result<()> {
        self.systemd_client.stop()?;
        Ok(())
    }

    fn enable_cpus_topdown(&self, cpus: &str) -> Result<()> {
        self.fs_manager.enable_cpus_topdown(cpus)
    }

    fn freeze(&self, state: FreezerState) -> Result<()> {
        match state {
            FreezerState::Thawed => self.systemd_client.thaw()?,
            FreezerState::Frozen => self.systemd_client.freeze()?,
            FreezerState::Freezing => return Err(Error::InvalidArgument),
        }

        Ok(())
    }

    fn pids(&self) -> Result<Vec<CgroupPid>> {
        self.fs_manager.pids()
    }

    fn set(&mut self, resources: &LinuxResources) -> Result<()> {
        let mut props = vec![];

        if let Some(linux_cpu) = resources.cpu() {
            self.set_cpuset(&mut props, linux_cpu)?;
            self.set_cpu(&mut props, linux_cpu)?;
        }

        if let Some(linux_memory) = resources.memory() {
            self.set_memory(&mut props, linux_memory)?;
        }

        if let Some(linux_pids) = resources.pids() {
            self.set_pids(&mut props, linux_pids)?;
        }

        self.systemd_client.set_properties(&props)?;

        Ok(())
    }

    fn stats(&self) -> CgroupStats {
        self.fs_manager.stats()
    }

    fn memberships(&self) -> &CgroupMembership {
        self.fs_manager.memberships()
    }

    fn mounts(&self) -> HashMap<String, PathBuf> {
        self.fs_manager.mounts()
    }

    fn systemd(&self) -> bool {
        true
    }

    fn v2(&self) -> bool {
        self.fs_manager.v2()
    }
}

fn new_unit_name(scope_prefix: &str, name: &str) -> String {
    // By default, we create a scope unless the user explicitly asks
    // for a slice.
    if !name.ends_with(SLICE_SUFFIX) {
        if scope_prefix.is_empty() {
            // {name}.scope
            return format!("{}{}", name, SCOPE_SUFFIX);
        }
        // {scope_prefix}-{name}.scope
        return format!("{}-{}{}", scope_prefix, name, SCOPE_SUFFIX);
    }

    name.to_string()
}

#[inline]
/// Convert milliseconds to microseconds.
fn ms_to_us(ms: u64) -> u64 {
    ms * 1_000
}

#[inline]
/// Convert seconds to microseconds.
fn s_to_us(s: u64) -> u64 {
    s * 1_000_000
}

#[cfg(test)]
mod tests {
    //! Tests for the `SystemdManager` implementation of the `Manager`
    //! trait.
    //!
    //! Don't run tests in parallel, use `--test-threads=1`!
    //!

    use std::path::{Path, PathBuf};
    use std::thread::sleep;
    use std::time::Duration;

    use oci_spec::runtime::{LinuxCpuBuilder, LinuxMemoryBuilder, LinuxResourcesBuilder};
    use rand::distributions::Alphanumeric;
    use rand::Rng;

    use crate::core::error::PathError;
    use crate::core::{discover, CgroupVersion, HostPaths};
    use crate::fs::cpu::CpuController;
    use crate::fs::memory::MemController;
    use crate::fs::{ControllIdentifier, Controller, Subsystem};
    use crate::oci::systemd::*;
    use crate::oci::tests::{MEMORY_1G, MEMORY_2G, MEMORY_512M};
    use crate::tests::spawn_sleep_inf;
    use crate::{skip_if_cgroups_v1, skip_if_cgroups_v2, skip_if_no_systemd, skip_if_not_root};

    fn new_cgroups_path() -> (String, String, String) {
        let rand_string: String = rand::thread_rng()
            .sample_iter(&Alphanumeric)
            .take(5)
            .map(char::from)
            .collect();
        (
            "cgroupsrs-test.slice".to_string(),
            "cri".to_string(),
            format!("pod{}", rand_string),
        )
    }

    fn new_systemd_manager<'a>() -> SystemdManager<'a> {
        let (slice, scope_prefix, name) = new_cgroups_path();
        let topology = discover(&HostPaths::default()).unwrap();
        SystemdManager::new(topology, &format!("{}:{}:{}", slice, scope_prefix, name)).unwrap()
    }

    fn managed_cgroup_path(manager: &SystemdManager<'_>, subsystem: Option<&str>) -> PathBuf {
        let slice_base = expand_slice(manager.slice()).unwrap();
        let base = CgroupPath::new(&slice_base)
            .unwrap()
            .join(&CgroupPath::new(manager.unit()).unwrap());
        if manager.v2() {
            manager
                .topology()
                .cgroupfs_root()
                .unwrap()
                .join(base.as_path())
        } else {
            let subsystem = subsystem.expect("cgroup v1 requires a subsystem");
            manager
                .mounts()
                .get(subsystem)
                .expect("cgroup v1 subsystem mountpoint should exist")
                .join(base.as_path())
        }
    }

    fn run_set_resources_failed(resources: LinuxResources) {
        let mut child = spawn_sleep_inf();
        let mut manager = new_systemd_manager();
        manager
            .add_proc(CgroupPid {
                pid: child.id() as u64,
            })
            .unwrap();
        assert!(manager.set(&resources).is_err());
        manager.destroy().unwrap();
        child.wait().unwrap();
    }

    fn run_set_resources<F>(linux_resources: LinuxResources, test_fn: F)
    where
        F: FnOnce(&mut SystemdManager),
    {
        let mut manager = new_systemd_manager();
        let mut child = spawn_sleep_inf();

        manager
            .add_proc(CgroupPid {
                pid: child.id() as u64,
            })
            .unwrap();
        manager.set(&linux_resources).unwrap();

        test_fn(&mut manager);

        manager.destroy().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn test_new_unit_name() {
        assert_eq!(new_unit_name("test", "unit"), "test-unit.scope");
        assert_eq!(new_unit_name("test", "unit.slice"), "unit.slice");
        assert_eq!(new_unit_name("", "unit"), "unit.scope");
        assert_eq!(new_unit_name("", "unit.slice"), "unit.slice");
        assert_eq!(new_unit_name("prefix", "unit"), "prefix-unit.scope");
    }

    #[test]
    fn test_slice_and_unit() {
        let (slice, scope_prefix, name) = new_cgroups_path();
        let (actual_slice, actual_unit) =
            SystemdManager::parse_slice_and_unit(&format!("{}:{}:{}", slice, scope_prefix, name))
                .unwrap();

        assert_eq!(actual_slice, "cgroupsrs-test.slice");
        assert_eq!(actual_unit, format!("{scope_prefix}-{name}.scope"));
    }

    #[test]
    fn test_new_uses_relative_slice_and_unit_paths() {
        for version in [CgroupVersion::V1, CgroupVersion::V2] {
            let fixture = crate::tests::topology_fixture(version, "memory");
            let root = fixture.topology.fixture_root().unwrap();
            let mount = match version {
                CgroupVersion::V1 => root.join("memory"),
                CgroupVersion::V2 => root.to_path_buf(),
            };
            for (input, expected) in [
                ("-.slice:scope:unit", "scope-unit.scope"),
                (
                    "test-child.slice:scope:unit",
                    "test.slice/test-child.slice/scope-unit.scope",
                ),
            ] {
                let manager = SystemdManager::new(fixture.topology.clone(), input).unwrap();
                let memory: &MemController = manager.fs_manager.cgroup().controller_of().unwrap();
                assert_eq!(memory.path(), mount.join(expected));
                assert!(Arc::ptr_eq(manager.topology(), &fixture.topology));
            }
        }
    }

    #[test]
    fn test_new_rejects_absolute_unit_path() {
        for version in [CgroupVersion::V1, CgroupVersion::V2] {
            let fixture = crate::tests::topology_fixture(version, "memory");
            for input in ["-.slice::/outside", "test.slice::/outside"] {
                assert!(matches!(
                    SystemdManager::new(fixture.topology.clone(), input),
                    Err(Error::Core(CoreError::PathError(PathError::AbsolutePath {
                        input,
                        operation,
                    }))) if input == Path::new("/outside.scope") && operation == "CgroupPath::new"
                ));
            }
        }
    }

    #[test]
    fn test_destory() {
        skip_if_not_root!();
        skip_if_no_systemd!();

        let (slice, scope_prefix, name) = new_cgroups_path();
        let topology = discover(&HostPaths::default()).unwrap();
        let mut manager =
            SystemdManager::new(topology, &format!("{}:{}:{}", slice, scope_prefix, name)).unwrap();

        let cgroup_path = managed_cgroup_path(&manager, (!manager.v2()).then_some("memory"));
        // Before starting the unit, no cgroup should exist.
        assert!(!cgroup_path.exists());

        let mut child = spawn_sleep_inf();
        manager
            .add_proc(CgroupPid {
                pid: child.id() as u64,
            })
            .unwrap();

        // Now cgroup should exist.
        assert!(cgroup_path.exists());

        manager.destroy().unwrap();

        // This process should be killed.
        child.wait().unwrap();

        // No cgroup should exist after destroy, retry 5 times at 1-second
        // intervals.
        for _ in 0..5 {
            if !cgroup_path.exists() {
                break;
            }
            sleep(Duration::from_secs(1));
        }
        assert!(!cgroup_path.exists());
        // Unit should be stopped.
        assert!(!manager.systemd_client.exists());
    }

    fn controller<'a, T>(fs_manager: &'a FsManager) -> &'a T
    where
        &'a T: From<&'a Subsystem>,
        T: Controller + ControllIdentifier,
    {
        let controller: &T = fs_manager.cgroup().controller_of().unwrap();

        controller
    }

    #[test]
    fn test_set_cpu() {
        skip_if_not_root!();
        skip_if_no_systemd!();

        // 1024 shares, every 100ms allows to use 1 CPU
        let linux_cpu = LinuxCpuBuilder::default()
            .shares(1024u64)
            .quota(100000i64)
            .period(100000u64)
            .quota(100000i64)
            .build()
            .unwrap();

        let linux_resources = LinuxResourcesBuilder::default()
            .cpu(linux_cpu)
            .build()
            .unwrap();

        run_set_resources(linux_resources, |manager| {
            let controller: &CpuController = controller(&manager.fs_manager);
            let shares = controller.shares().unwrap();
            let period = controller.cfs_period().unwrap();
            let quota = controller.cfs_quota().unwrap();

            if manager.v2() {
                assert_eq!(shares, conv::cpu_shares_to_cgroup_v2(1024));
            } else {
                assert_eq!(shares, 1024);
            }

            assert_eq!(period, 100000);
            assert_eq!(quota, 100000);
        })
    }

    #[test]
    fn test_set_memory_v2() {
        skip_if_not_root!();
        skip_if_no_systemd!();
        skip_if_cgroups_v1!();

        // Expected failure: swap < limit
        let linux_memory = LinuxMemoryBuilder::default()
            .limit(MEMORY_1G)
            .swap(MEMORY_512M)
            .build()
            .unwrap();
        let linux_resources = LinuxResourcesBuilder::default()
            .memory(linux_memory)
            .build()
            .unwrap();
        run_set_resources_failed(linux_resources);

        // Expected success
        let linux_memory = LinuxMemoryBuilder::default()
            .limit(MEMORY_512M)
            .swap(MEMORY_1G)
            .reservation(MEMORY_2G)
            .build()
            .unwrap();
        let linux_resources = LinuxResourcesBuilder::default()
            .memory(linux_memory)
            .build()
            .unwrap();
        run_set_resources(linux_resources, |manager| {
            let controller: &MemController = controller(&manager.fs_manager);
            let memory_stat = controller.memory_stat().unwrap();
            let memory_swap_stat = controller.memswap().unwrap();

            assert_eq!(memory_stat.limit_in_bytes, MEMORY_512M);
            assert_eq!(memory_swap_stat.limit_in_bytes, MEMORY_512M);
            assert_eq!(memory_stat.soft_limit_in_bytes, MEMORY_2G);
        });
    }

    #[test]
    fn test_set_memory_v1() {
        skip_if_not_root!();
        skip_if_no_systemd!();
        skip_if_cgroups_v2!();

        // Expected success
        let linux_memory = LinuxMemoryBuilder::default()
            .limit(MEMORY_512M)
            .build()
            .unwrap();
        let linux_resources = LinuxResourcesBuilder::default()
            .memory(linux_memory)
            .build()
            .unwrap();
        run_set_resources(linux_resources, |manager| {
            let controller: &MemController = controller(&manager.fs_manager);
            let memory_stat = controller.memory_stat().unwrap();
            assert_eq!(memory_stat.limit_in_bytes, MEMORY_512M);
        });
    }
}

#[cfg(test)]
mod topology_tests {
    use super::SystemdManager;
    use crate::core::{CgroupPath, CgroupVersion};
    use crate::oci::FsManager;
    use crate::Manager;
    use std::fs;
    use std::sync::Arc;

    #[test]
    fn test_pids_before_creation_and_after_removal() {
        for version in [CgroupVersion::V1, CgroupVersion::V2] {
            let fixture = crate::tests::topology_fixture(version, "memory");
            // Construction and pids() require no D-Bus connection. This tests
            // filesystem delegation, not the lifetime of a real systemd unit.
            let manager =
                SystemdManager::new(fixture.topology.clone(), "test.slice:scope:unit").unwrap();
            let root = fixture.topology.fixture_root().unwrap();
            let mount = if version == CgroupVersion::V1 {
                root.join("memory")
            } else {
                root.to_path_buf()
            };
            let directory = mount.join("test.slice/scope-unit.scope");
            let tasks = directory.join(if version == CgroupVersion::V1 {
                "tasks"
            } else {
                "cgroup.threads"
            });

            assert!(manager.pids().unwrap().is_empty());
            fs::create_dir_all(&directory).unwrap();
            fs::write(&tasks, "100\n").unwrap();
            assert_eq!(manager.pids().unwrap(), [crate::CgroupPid::from(100)]);
            fs::remove_file(&tasks).unwrap();
            assert!(matches!(
                manager.pids().unwrap_err(),
                crate::oci::Error::Cgroupfs(error) if error.is_not_found()
            ));
            fs::remove_dir(&directory).unwrap();
            assert!(manager.pids().unwrap().is_empty());
        }
    }

    #[test]
    fn test_managers_share_topology_without_rediscovery() {
        for version in [CgroupVersion::V1, CgroupVersion::V2] {
            let fixture = crate::tests::topology_fixture(version, "memory");
            fs::remove_dir_all(fixture.topology.mountinfo_path().parent().unwrap()).unwrap();

            let fs_manager = FsManager::new(
                fixture.topology.clone(),
                CgroupPath::new("workloads").unwrap(),
            )
            .unwrap();
            let manager =
                SystemdManager::new(fixture.topology.clone(), "test.slice:scope:unit").unwrap();
            assert_eq!(manager.slice(), "test.slice");
            assert_eq!(manager.unit(), "scope-unit.scope");
            assert_eq!(manager.v2(), version == CgroupVersion::V2);
            let root = fixture.topology.fixture_root().unwrap();
            if version == CgroupVersion::V1 {
                assert_eq!(
                    manager.mounts().get("memory").unwrap(),
                    &root.join("memory")
                );
            } else {
                assert_eq!(
                    manager.cgroup_path(None).unwrap(),
                    root.join("test.slice/scope-unit.scope")
                );
            }
            assert!(Arc::ptr_eq(manager.topology(), &fixture.topology));
            assert!(Arc::ptr_eq(manager.topology(), fs_manager.topology()));
        }
    }
}
