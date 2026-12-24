use super::*;
use crate::engine::outbound::OutboundManager;
use crate::engine::proxy_provider::ProxyProviderConfig;
use std::time::Instant;

#[test]
fn subscription_replacement_invalidates_affected_paths_and_preserves_live_nodes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("feed.json");
    let mut provider: ProxyProviderConfig =
        nextjson::from_str(r#"{"name":"feed","type":"file"}"#).unwrap();
    provider.path = Some(path.to_string_lossy().into_owned());
    let initial = r#"[
        {"type":"socks5","tag":"A","server":"old.test","port":1080},
        {"type":"socks5","tag":"B","server":"stable.test","port":1081}
    ]"#;
    std::fs::write(&path, initial).unwrap();
    let config = nextjson::from_str(
        r#"{"outbounds":[
        {"type":"direct","tag":"local"},
        {"type":"fallback","tag":"parent","outbounds":["manual","local"]},
        {"type":"selector","tag":"manual","outbounds":["local","explicit"]},
        {"type":"fallback","tag":"explicit","outbounds":["A","B"]},
        {"type":"load-balance","strategy":"smart","tag":"auto","use":["feed"]},
        {"type":"url-test","tag":"unrelated","outbounds":["B","local"]}
    ]}"#,
    )
    .unwrap();
    let manager = OutboundManager::new_isolated(
        Arc::new(RwLock::new(config)),
        vec![provider],
        Arc::new(ConnectionTracker::new()),
        DialContext::new(None, false),
    )
    .unwrap();
    let proxy = |tag: &str| manager.get_proxy(tag).unwrap();
    let reload = |text: &str| -> Result<()> {
        std::fs::write(&path, text)?;
        manager.proxy_provider_manager().reload_provider("feed")?;
        manager.sync_provider_proxies()
    };
    let before = [
        "A",
        "B",
        "explicit",
        "auto",
        "manual",
        "parent",
        "unrelated",
    ]
    .map(proxy);
    manager.set_selector_proxy("manual", "explicit").unwrap();
    let explicit = before[2].as_group().unwrap();
    let auto = before[3].as_group().unwrap();
    let parent = before[5].as_group().unwrap();
    let delay = Some(Duration::from_millis(40));
    explicit.record_success("B", delay);
    for _ in 0..2 {
        explicit.record_failure("A");
        parent.record_failure("manual");
    }
    let smart = auto.smart.as_ref().unwrap();
    let target = TargetAddr::Domain("service.test".into(), 443);
    let udp = Route::new(&target, true);
    let tcp = Route::new(&target, false);
    let now = Instant::now();
    auto.record_success("A", Some(Duration::from_millis(1)));
    auto.record_success("B", delay);
    smart.submitted(1, udp, now);
    smart.report(0, tcp, false, now);
    assert_eq!(smart.choose(auto, Some(udp), now).unwrap().0, 1);
    assert_eq!(auto.primary_for(Some(&target)).unwrap(), "B");
    assert_eq!(explicit.effective_member().unwrap(), "B");
    assert_eq!(parent.effective_member().unwrap(), "local");

    reload(initial).unwrap();
    assert!(reload(&initial.replace("\"A\"", "\"missing\"")).is_err());
    for old in &before {
        assert!(Arc::ptr_eq(old, &proxy(old.tag())));
    }
    let changed = initial.replace("old.test", "new.test");
    reload(&changed).unwrap();
    for old in &before {
        assert_eq!(
            Arc::ptr_eq(old, &proxy(old.tag())),
            matches!(old.tag(), "B" | "unrelated"),
            "{}",
            old.tag()
        );
    }
    assert_eq!(manager.get_selector_proxy("manual").unwrap(), "explicit");
    assert_eq!(
        proxy("parent")
            .as_group()
            .unwrap()
            .effective_member()
            .unwrap(),
        "manual"
    );
    let updated = proxy("explicit");
    let updated = updated.as_group().unwrap();
    assert_eq!(updated.effective_member().unwrap(), "A");
    assert_eq!(updated.member_latencies()["B"], delay);
    let next = proxy("auto");
    let next = next.as_group().unwrap();
    assert_eq!(next.member_latencies()["A"], None);
    next.record_success("A", Some(Duration::from_millis(1)));
    assert_eq!(next.primary_for(Some(&target)).unwrap(), "A");
    assert_eq!(
        next.smart
            .as_ref()
            .unwrap()
            .choose(next, Some(udp), now)
            .unwrap()
            .0,
        0
    );
    assert_eq!(
        next.resolved().unwrap().server_addr().unwrap().0,
        "new.test"
    );

    // A credentials-only change has the same identity boundary as a new server.
    let current = proxy("A");
    reload(&changed.replace("1080", r#"1080,"username":"user","password":"new""#)).unwrap();
    assert!(!Arc::ptr_eq(&current, &proxy("A")));
    assert!(Arc::ptr_eq(&before[1], &proxy("B")));
}

#[test]
fn reordered_and_removed_nodes_update_shared_parents_atomically() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nodes.json");
    let mut feed: ProxyProviderConfig =
        nextjson::from_str(r#"{"name":"feed","type":"file"}"#).unwrap();
    feed.path = Some(path.to_string_lossy().into_owned());
    let save = |order: &[&str]| {
        let nodes = order
            .iter()
            .map(|tag| {
                format!(r#"{{"type":"socks5","tag":"{tag}","server":"localhost","port":1080}}"#)
            })
            .collect::<Vec<_>>()
            .join(",");
        std::fs::write(&path, format!("[{nodes}]")).unwrap();
    };
    save(&["A", "B"]);
    let config = nextjson::from_str(
        r#"{"outbounds":[
        {"type":"direct","tag":"local"},
        {"type":"fallback","tag":"top","outbounds":["left","right"]},
        {"type":"selector","tag":"left","outbounds":["local","child"]},
        {"type":"fallback","tag":"right","outbounds":["child"]},
        {"type":"selector","tag":"child","outbounds":["local"],"use":["feed"]},
        {"type":"fallback","tag":"fixed","outbounds":["local"]}
    ]}"#,
    )
    .unwrap();
    let manager = OutboundManager::new_isolated(
        Arc::new(RwLock::new(config)),
        vec![feed],
        Arc::new(ConnectionTracker::new()),
        DialContext::new(None, false),
    )
    .unwrap();
    let proxy = |tag: &str| manager.get_proxy(tag).unwrap();
    let refresh = || -> Result<()> {
        manager.proxy_provider_manager().reload_provider("feed")?;
        manager.sync_provider_proxies()
    };
    let original = ["A", "B", "fixed", "child", "left", "right", "top"].map(proxy);
    manager.set_selector_proxy("left", "child").unwrap();
    manager.set_selector_proxy("child", "B").unwrap();
    let list_start = manager.proxy_list.read().as_ptr();
    refresh().unwrap();
    assert_eq!(list_start, manager.proxy_list.read().as_ptr());
    save(&["B", "A"]);
    refresh().unwrap();
    for (i, old) in original.iter().enumerate() {
        assert_eq!(Arc::ptr_eq(old, &proxy(old.tag())), i < 3, "{}", old.tag());
    }
    assert_eq!(proxy("child").group_members().unwrap(), ["local", "B", "A"]);
    assert_eq!(manager.get_selector_proxy("child").as_deref(), Some("B"));
    save(&["C", "A"]);
    refresh().unwrap();
    assert!(manager.get_proxy("B").is_none());
    assert_eq!(proxy("child").group_members().unwrap(), ["local", "C", "A"]);
    assert_eq!(manager.get_selector_proxy("child"), None);
    assert_eq!(manager.get_selector_proxy("left").as_deref(), Some("child"));
    let stable = manager.get_all_tags();
    let top = proxy("top");
    save(&["local"]);
    assert!(refresh().is_err());
    assert_eq!(stable, manager.get_all_tags());
    assert!(Arc::ptr_eq(&top, &proxy("top")));
    // A handle held by an embedder may have removed a node after publication.
    manager.registry().write().remove("A");
    manager.sync_provider_proxies().unwrap();
    assert!(Arc::ptr_eq(&original[0], &proxy("A")));
    assert!(!Arc::ptr_eq(&top, &proxy("top")));
}
