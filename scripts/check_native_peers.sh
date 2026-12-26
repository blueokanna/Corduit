#!/bin/sh
# Run as root inside a disposable Linux network namespace.
set -eu
umask 077

binary=$(realpath "$1")
ssh_user=$2
sshd=$(command -v sshd)
test -x "$binary"
test "$ssh_user" != root
id "$ssh_user" >/dev/null
test -c /dev/net/tun
test -d /run/sshd
ip link set lo up

# OpenVPN executes the authentication hook. On hosts with a noexec /run,
# keep the fixture on the same file system as the installed configuration.
work=$(mktemp -d /etc/openvpn/corduit-peers.XXXXXX)
peer_pid=
tunnel_device=
stop_peer() {
    if [ -n "$peer_pid" ]; then
        kill "$peer_pid" 2>/dev/null || true
        wait "$peer_pid" 2>/dev/null || true
        peer_pid=
    fi
}
cleanup() {
    stop_peer
    if [ -n "$tunnel_device" ]; then
        ip tuntap del dev "$tunnel_device" mode tun 2>/dev/null || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

wait_for_peer() {
    for attempt in $(seq 1 100); do
        if ! kill -0 "$peer_pid" 2>/dev/null; then break; fi
        if grep -Fq "$1" "$2"; then return; fi
        sleep 0.1
    done
    cat "$2" >&2
    return 1
}

run_case() (
    test_name=$1
    peer_log=$2
    deadline=45s
    status=0
    printf '\nRunning %s\n' "$test_name"
    timeout "$deadline" "$binary" --ignored --exact "$test_name" --color=never --nocapture >result 2>&1 || status=$?
    cat result
    if [ "$status" -eq 0 ] && grep -q '^test result: ok\. 1 passed;' result; then
        exit 0
    fi
    case "$status" in
        0)
            printf '%s did not report exactly one passing test\n' "$test_name" >&2
            status=1
            ;;
        124) printf '%s exceeded its %s deadline\n' "$test_name" "$deadline" >&2 ;;
        *) printf '%s exited with status %s\n' "$test_name" "$status" >&2 ;;
    esac
    cat "$peer_log" >&2
    exit "$status"
)

chmod 0711 "$work"
cd "$work"
ssh-keygen -q -t ed25519 -N '' -f ssh-host
ssh-keygen -q -t ed25519 -N '' -f ssh-client
chmod 0644 ssh-client.pub
cat >sshd_config <<EOF
ListenAddress 127.0.0.1
Port 32103
HostKey $work/ssh-host
AuthorizedKeysFile $work/ssh-client.pub
PidFile $work/sshd.pid
AllowUsers $ssh_user
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowTcpForwarding local
PermitTunnel point-to-point
PermitTTY no
RekeyLimit 256K
EOF
if [ "${CORDUIT_TEST_SSH_PAM:-no}" = yes ]; then
    printf 'UsePAM yes\n' >>sshd_config
fi
"$sshd" -D -e -f "$work/sshd_config" >sshd.log 2>&1 &
peer_pid=$!
wait_for_peer 'Server listening on 127.0.0.1' sshd.log
unset CORDUIT_SSH_TEST_PASSWORD
CORDUIT_SSH_TEST_USER="$ssh_user" CORDUIT_SSH_TEST_PORT=32103 \
    CORDUIT_SSH_TEST_HOST_KEY="$(cat ssh-host.pub)" \
    CORDUIT_SSH_TEST_PRIVATE_KEY="$(cat ssh-client)" \
    run_case engine::outbound::ssh::tests::sshd_loopback sshd.log
ip tuntap add dev tun75 mode tun user "$ssh_user"
tunnel_device=tun75
ip addr add 10.75.0.1 peer 10.75.0.2 dev tun75
ip -6 addr add fd75::1/64 dev tun75 nodad
ip link set tun75 mtu 1400 up
CORDUIT_SSH_TEST_USER="$ssh_user" CORDUIT_SSH_TEST_PORT=32103 \
    CORDUIT_SSH_TEST_HOST_KEY="$(cat ssh-host.pub)" \
    CORDUIT_SSH_TEST_PRIVATE_KEY="$(cat ssh-client)" \
    run_case engine::outbound::ssh::tests::sshd_udp_loopback sshd.log
ip tuntap del dev tun75 mode tun
tunnel_device=
stop_peer

openvpn --version >openvpn.version
head -n 1 openvpn.version
grep -Eq '^OpenVPN 2\.6\.[0-9]+' openvpn.version
printf '[req]\ndistinguished_name=dn\n[dn]\n' >openssl.cnf
openssl req -config openssl.cnf -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -noenc -keyout ca.key -out ca.pem -subj /CN=Corduit-CI -days 1 \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign
issue_certificate() {
    name=$1
    curve=$2
    eku=$3
    openssl req -config openssl.cnf -new -newkey ec -pkeyopt "ec_paramgen_curve:$curve" \
        -noenc -keyout "$name.key" -out "$name.csr" -subj "/CN=$name.corduit.test"
    printf 'subjectAltName=DNS:%s.corduit.test\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\n' \
        "$name" "$eku" >"$name.ext"
    openssl x509 -req -in "$name.csr" -CA ca.pem -CAkey ca.key -CAcreateserial \
        -extfile "$name.ext" -days 1 -out "$name.pem"
}
issue_certificate server P-256 serverAuth
issue_certificate client-p256 P-256 clientAuth
issue_certificate client-p384 P-384 clientAuth
openvpn --genkey secret tls-crypt.key

export CORDUIT_OPENVPN_SERVER=127.0.0.1 CORDUIT_OPENVPN_PORT=32104
export CORDUIT_OPENVPN_SNI=server.corduit.test
export CORDUIT_OPENVPN_CA_CERT="$work/ca.pem" CORDUIT_OPENVPN_TLS_CRYPT="$work/tls-crypt.key"
unset CORDUIT_OPENVPN_TLS_AUTH CORDUIT_OPENVPN_AUTH CORDUIT_OPENVPN_KEY_DIRECTION
cat >authenticate <<'EOF'
#!/bin/sh
set -eu
{
    IFS= read -r user
    IFS= read -r password
} <"$1"
test "$user" = corduit-test && test "$password" = isolated-vpn-fixture
EOF
chmod 0700 authenticate

for spec in tcp:client-p256 udp:client-p256 udp:client-p384 tcp:password; do
    proto=${spec%%:*}
    identity=${spec#*:}
    server_proto=udp4
    if [ "$proto" = tcp ]; then server_proto=tcp4-server; fi
    unset CORDUIT_OPENVPN_USERNAME CORDUIT_OPENVPN_PASSWORD CORDUIT_OPENVPN_CLIENT_CERT CORDUIT_OPENVPN_CLIENT_KEY
    if [ "$identity" = password ]; then
        set -- --verify-client-cert none --auth-user-pass-verify "$work/authenticate" via-file \
            --script-security 2 --tls-version-max 1.2
        export CORDUIT_OPENVPN_USERNAME=corduit-test CORDUIT_OPENVPN_PASSWORD=isolated-vpn-fixture
        export CORDUIT_OPENVPN_TEST_ORIGIN=10.81.0.1
    else
        set -- --remote-cert-tls client --tls-version-min 1.3 --server-ipv6 fd81:ab::/64
        export CORDUIT_OPENVPN_CLIENT_CERT="$work/$identity.pem" CORDUIT_OPENVPN_CLIENT_KEY="$work/$identity.key"
        export CORDUIT_OPENVPN_TEST_ORIGIN=10.81.0.1,fd81:ab::1
    fi
    printf 'OpenVPN %s with %s\n' "$proto" "$identity"
    openvpn --local 127.0.0.1 --port 32104 --proto "$server_proto" --dev tun0 \
        --disable-dco --topology subnet --server 10.81.0.0 255.255.255.0 \
        --ca ca.pem --cert server.pem --key server.key --dh none \
        --data-ciphers AES-256-GCM:AES-128-GCM --tun-mtu 1400 \
        --tls-crypt tls-crypt.key --verb 3 "$@" >openvpn.log 2>&1 &
    peer_pid=$!
    wait_for_peer 'Initialization Sequence Completed' openvpn.log
    CORDUIT_OPENVPN_PROTO="$proto" \
        run_case engine::outbound::openvpn::tests::openvpn_26_external_peer openvpn.log
    stop_peer
done
