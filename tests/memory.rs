// Copyright (c) 2020 And Group
//
// SPDX-License-Identifier: Apache-2.0 or MIT
//

//! Integration tests for the memory controller.
use cgroups_rs::core::CgroupPath;
use cgroups_rs::fs::memory::{MemController, SetMemory};
use cgroups_rs::fs::{Cgroup, Controller, MaxValue, Resources};

#[test]
fn apply_v1_memory_and_memsw_limits_in_both_directions() {
    cgroups_rs::skip_if_not_root!();
    cgroups_rs::skip_if_cgroups_v2!();

    let h = cgroups_rs::fs::hierarchies::auto().unwrap();
    let cg = Cgroup::new(h, CgroupPath::new("test_v1_memory_memsw_order").unwrap()).unwrap();
    let memory: &MemController = cg.controller_of().unwrap();
    let mut resources = Resources::default();
    // The kernel rejects either order if it would transiently put memory
    // above memsw. Raising and lowering equal limits require opposite orders.
    for limit in [512 << 20, 1 << 30, 512 << 20] {
        resources.memory.memory_hard_limit = Some(limit);
        resources.memory.memory_swap_limit = Some(limit);
        cg.apply(&resources).unwrap();
        assert_eq!(memory.memory_stat().unwrap().limit_in_bytes, limit);
        assert_eq!(memory.memswap().unwrap().limit_in_bytes, limit);
    }
    cg.delete().unwrap();
}

#[test]
fn test_disable_oom_killer() {
    cgroups_rs::skip_if_not_root!();

    let h = cgroups_rs::fs::hierarchies::auto().unwrap();
    let cg = Cgroup::new(h, CgroupPath::new("test_disable_oom_killer").unwrap()).unwrap();
    {
        let mem_controller: &MemController = cg.controller_of().unwrap();

        // before disable
        let m = mem_controller.memory_stat().unwrap();
        assert!(!m.oom_control.oom_kill_disable);

        // now only v1
        if !mem_controller.v2() {
            // disable oom killer
            let r = mem_controller.disable_oom_killer();
            assert!(r.is_ok());

            // after disable
            let m = mem_controller.memory_stat().unwrap();
            assert!(m.oom_control.oom_kill_disable);
        }
    }
    cg.delete().unwrap();
}

#[test]
fn set_kmem_limit_v1() {
    cgroups_rs::skip_if_not_root!();
    cgroups_rs::skip_if_cgroups_v2!();

    let h = cgroups_rs::fs::hierarchies::auto().unwrap();
    let cg = Cgroup::new(h, CgroupPath::new("set_kmem_limit_v1").unwrap()).unwrap();
    {
        let mem_controller: &MemController = cg.controller_of().unwrap();
        mem_controller.set_kmem_limit(1).unwrap();
    }
    cg.delete().unwrap();
}

#[test]
fn read_root_memory_v2() {
    cgroups_rs::skip_if_not_root!();
    cgroups_rs::skip_if_cgroups_v1!();

    let root = Cgroup::load(
        cgroups_rs::fs::hierarchies::auto().unwrap(),
        CgroupPath::root(),
    );
    let controller: &MemController = root.controller_of().unwrap();
    let stats = controller.memory_stat().unwrap();
    assert!(!stats.stat.raw.is_empty());
    assert_eq!(stats.swappiness, None);
    let swap = controller.memswap().unwrap();
    // A namespace rooted at a child can still expose these controls.
    for (name, value) in [
        ("memory.current", stats.usage_in_bytes),
        ("memory.peak", stats.max_usage_in_bytes),
        ("memory.swap.current", swap.usage_in_bytes),
        ("memory.swap.peak", swap.max_usage_in_bytes),
    ] {
        assert_eq!(
            value.is_some(),
            controller.path().join(name).try_exists().unwrap(),
            "{name}"
        );
    }
    if stats.usage_in_bytes.is_none() {
        assert_eq!(controller.get_mem().unwrap(), SetMemory::default());
        assert_eq!(stats.limit_in_bytes, -1);
        assert_eq!(stats.soft_limit_in_bytes, 0);
        assert_eq!(swap.limit_in_bytes, -1);
    }
}

#[test]
fn set_mem_v2() {
    cgroups_rs::skip_if_not_root!();
    cgroups_rs::skip_if_cgroups_v1!();

    let h = cgroups_rs::fs::hierarchies::auto().unwrap();
    let cg = Cgroup::new(h, CgroupPath::new("set_mem_v2").unwrap()).unwrap();
    {
        let mem_controller: &MemController = cg.controller_of().unwrap();

        // before disable
        let m = mem_controller.get_mem().unwrap();
        // case 1: get default value
        assert_eq!(m.low, Some(MaxValue::Value(0)));
        assert_eq!(m.min, Some(MaxValue::Value(0)));
        assert_eq!(m.high, Some(MaxValue::Max));
        assert_eq!(m.max, Some(MaxValue::Max));

        // A rejected soft limit must leave the earlier memory.max untouched.
        let mut resources = Resources::default();
        resources.memory.memory_hard_limit = Some(512 << 20);
        resources.memory.memory_soft_limit = Some(-1);
        assert_eq!(
            cg.apply(&resources).unwrap_err().kind(),
            &cgroups_rs::fs::error::ErrorKind::CgroupVersion
        );
        assert_eq!(mem_controller.get_mem().unwrap(), m);

        // case 2: set parts
        let m = SetMemory {
            low: Some(MaxValue::Value(1024 * 1024 * 2)),
            high: Some(MaxValue::Value(1024 * 1024 * 1024 * 2)),
            min: Some(MaxValue::Value(1024 * 1024 * 3)),
            max: None,
        };
        let r = mem_controller.set_mem(m);
        assert!(r.is_ok());

        let m = mem_controller.get_mem().unwrap();
        // get
        assert_eq!(m.low, Some(MaxValue::Value(1024 * 1024 * 2)));
        assert_eq!(m.min, Some(MaxValue::Value(1024 * 1024 * 3)));
        assert_eq!(m.high, Some(MaxValue::Value(1024 * 1024 * 1024 * 2)));
        assert_eq!(m.max, Some(MaxValue::Max));

        // case 3: set parts
        let m = SetMemory {
            max: Some(MaxValue::Value(1024 * 1024 * 1024 * 2)),
            min: Some(MaxValue::Value(1024 * 1024 * 4)),
            high: Some(MaxValue::Max),
            low: None,
        };
        let r = mem_controller.set_mem(m);
        assert!(r.is_ok());

        let m = mem_controller.get_mem().unwrap();
        // get
        assert_eq!(m.low, Some(MaxValue::Value(1024 * 1024 * 2)));
        assert_eq!(m.min, Some(MaxValue::Value(1024 * 1024 * 4)));
        assert_eq!(m.max, Some(MaxValue::Value(1024 * 1024 * 1024 * 2)));
        assert_eq!(m.high, Some(MaxValue::Max));
    }

    cg.delete().unwrap();
}
