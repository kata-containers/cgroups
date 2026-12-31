// Copyright (c) 2020 And Group
//
// SPDX-License-Identifier: Apache-2.0 or MIT
//

//! Integration tests about the hugetlb subsystem
use cgroups_rs::core::CgroupPath;
use cgroups_rs::fs::hugetlb::{self, HugeTlbController};
use cgroups_rs::fs::{Cgroup, ControllerSelection};
use std::fs;

#[test]
fn test_hugetlb_sizes() {
    cgroups_rs::skip_if_not_root!();

    let h = cgroups_rs::fs::hierarchies::auto().unwrap();
    if h.v2() && !h.topology().unwrap().controllers().contains("hugetlb") {
        eprintln!("Skipping HugeTLB test because the v2 controller is unavailable");
        return;
    }
    let cg = Cgroup::builder(h, CgroupPath::new("test_hugetlb_sizes").unwrap())
        .controllers(ControllerSelection::Only(vec!["hugetlb".to_owned()]))
        .create()
        .unwrap();
    let controller: &HugeTlbController = cg.controller_of().unwrap();
    let sizes = controller.get_sizes();
    let sizes_count = fs::read_dir(hugetlb::HUGEPAGESIZE_DIR).unwrap().count();
    assert_eq!(sizes.len(), sizes_count);

    for size in sizes {
        assert!(controller.size_supported(&size));
        assert_eq!(controller.failcnt(&size).unwrap(), 0);
        assert_eq!(controller.usage_in_bytes(&size).unwrap(), 0);
        if cg.v2() {
            // The initial v2 limit is "max". Exercise the numeric reader
            // with a byte limit aligned to every hugepage size.
            controller.set_limit_in_bytes(&size, 0).unwrap();
            assert_eq!(controller.limit_in_bytes(&size).unwrap(), 0);
        } else {
            controller.limit_in_bytes(&size).unwrap();
            assert_eq!(controller.max_usage_in_bytes(&size).unwrap(), 0);
        }
    }
    cg.delete().unwrap();
}
