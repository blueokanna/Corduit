use super::*;
use windows::Win32::Foundation::FWP_E_FILTER_NOT_FOUND;

fn fixture() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("Corduit 测试.exe");
    std::fs::copy(std::env::current_exe().unwrap(), &path).unwrap();
    (dir, path)
}

#[test]
fn resolves_and_deduplicates_app_ids_before_opening_bfe() {
    let (_dir, path) = fixture();
    let ids = applications(&[path.clone(), path.clone()]).unwrap();
    assert_eq!(ids.len(), 1);
    assert!(!ids[0].bytes().is_empty());
    for input in [
        vec![],
        vec![path.clone(); 257],
        vec![path, std::env::current_exe().unwrap()],
        vec![PathBuf::from("relative.exe")],
        vec![PathBuf::from(r"\\host\share\app.exe")],
    ] {
        assert_eq!(
            applications(&input).err().unwrap().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}

#[test]
#[ignore = "requires local BFE permissions on Windows"]
fn dynamic_session_installs_and_removes_only_its_own_filters() {
    let (_dir, path) = fixture();
    // Use only the disposable copy above. Never run that file or change any routes.
    let mut luid = windows::Win32::NetworkManagement::Ndis::NET_LUID_LH::default();
    // SAFETY: Windows initializes the entire union on success. Index 1 is loopback.
    let luid = unsafe {
        windows::Win32::NetworkManagement::IpHelper::ConvertInterfaceIndexToLuid(1, &mut luid)
            .ok()
            .unwrap();
        luid.Value
    };
    let observer = AppRouteGuard::open().unwrap();
    let first = AppRouteGuard::attach(luid, std::slice::from_ref(&path)).unwrap();
    let second = AppRouteGuard::attach(luid, &[path]).unwrap();
    let ids = first.filter_ids().to_vec();
    assert_eq!(ids.len(), 2);
    let query = |id, layer| {
        let mut found = ptr::null_mut();
        // SAFETY: observer owns a live BFE handle. Free the allocation on success.
        unsafe {
            let result = FwpmFilterGetById0(observer.engine, id, &mut found);
            if result == 0 {
                let filter = *found;
                FwpmFreeMemory0(&mut found.cast());
                assert_eq!(filter.layerKey, layer);
                assert_eq!(filter.numFilterConditions, 3);
                assert_eq!(filter.action.r#type, FWP_ACTION_BLOCK);
            }
            result
        }
    };
    for (&id, layer) in ids.iter().zip(LAYERS) {
        assert_eq!(query(id, layer), 0);
    }
    drop(first);
    for ((id, &other), layer) in ids.into_iter().zip(second.filter_ids()).zip(LAYERS) {
        assert_eq!(query(id, layer), FWP_E_FILTER_NOT_FOUND.0 as u32);
        assert_eq!(query(other, layer), 0);
    }
}
