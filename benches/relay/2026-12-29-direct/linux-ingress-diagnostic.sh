#!/usr/bin/env bash
set -eu
cd "$HOME/corduit-tun-load"
source_file=src/netstack/tun.rs
backup=$(mktemp tun-diag-source.XXXXXX)
cp -p "$source_file" "$backup"
trap 'mv "$backup" "$source_file"' EXIT
python3 - "$source_file" <<'PY'
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
before, after = path.read_text().split('    fn start_fastun(', 1)
reader, rest = after.split('        self.workers.push(reader);', 1)
reader = reader.replace(
    'let (tx_to_stack, rx_from_tun) = mpsc::sync_channel(TUN_RX_QUEUE_CAPACITY);',
    '''let capacity = std::env::var("CORDUIT_TUN_DIAG_INGRESS_CAPACITY")
            .unwrap().parse::<usize>().unwrap();
        let (tx_to_stack, rx_from_tun) = mpsc::sync_channel(capacity);''',
    1,
)
reader = reader.replace(
    'let mut slab = PacketSlab::default();',
    '''let mut slab = PacketSlab::default();
                let mut full = 0u64;
                let mut dns_full = 0u64;''',
    1,
)
reader = reader.replace(
    '''if slab.try_send(&tx_to_stack, n).is_err() {
                                break;
                            }''',
    '''match slab.try_send(&tx_to_stack, n) {
                                Ok(true) => (),
                                Ok(false) => {
                                    full += 1;
                                    use super::solidtcp::packet::{TransportInfo, parse_packet};
                                    if let Ok(packet) = parse_packet(slab.buffer(n))
                                        && matches!(packet.transport, TransportInfo::Udp(..))
                                        && packet.dst_socket().is_some_and(|addr| addr.port() == 53)
                                    {
                                        dns_full += 1;
                                    }
                                }
                                Err(()) => break,
                            }''',
    1,
)
reader = reader.replace('                shutdown_read.cancel();',
    '''                println!("fastun_ingress_capacity={capacity} fastun_ingress_drops={full} fastun_ingress_dns_drops={dns_full}");
                shutdown_read.cancel();''', 1)
assert 'fastun_ingress_dns_drops' in reader and 'dns_full += 1' in reader
path.write_text(before + '    fn start_fastun(' + reader + '        self.workers.push(reader);' + rest)
PY
~/.cargo/bin/cargo bench --locked -j 4 --bench relay --no-run --message-format=json > diag-artifacts.jsonl
driver=$(jq -er 'select(.target.name == "relay" and .executable != null).executable' diag-artifacts.jsonl)
sha256sum "$driver"
sudo -n unshare --net -- sh -ec '
    ip link set lo up
    for capacity in 128 256 256 128; do
        CORDUIT_TUN_DIAG_INGRESS_CAPACITY=$capacity "$1" --mixed-direct tun 15
    done
' sh "$driver"
