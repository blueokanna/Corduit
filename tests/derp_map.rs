#![cfg(any(feature = "tailscale", feature = "tailscale-core"))]

use corduit::protocol::tailscale::map::{ControlMap, DerpRegion, Netmap};

#[test]
fn public_derp_literals_and_control_map_replacements() {
    let region = DerpRegion {
        id: 3,
        nodes: vec![],
    };
    let mut network = Netmap {
        self_node: None,
        peers: Default::default(),
        derp: [(region.id, region)].into(),
    };
    let mut control = ControlMap::default();
    for restricted in [true, false, true] {
        let delta = nextjson::json!({"DERPMap":{"Regions":{"1":{
            "RegionID":1,"Nodes":[{"HostName":"relay.example"}],"NoMeasureNoHome":restricted
        }}}});
        control.apply(&delta).unwrap();
        network.apply(&delta).unwrap();
        let home = nextjson::json!({"Node":{"HomeDERP":1}});
        network.apply(&home).unwrap();
        control.apply(&home).unwrap();
        assert_eq!(network.derp, control.network.derp);
        assert_eq!(network.home_region().is_none(), restricted);
        assert_eq!(control.peer_only.contains_key(&1), restricted);
        assert_eq!(control.region(1).unwrap().id, 1);
        assert!(control.region(3).is_none());
    }
    control
        .apply(&nextjson::json!({"DERPMap":{"Regions":{}}}))
        .unwrap();
    assert!(control.region(1).is_none());
}
