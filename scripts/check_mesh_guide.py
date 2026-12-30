#!/usr/bin/env python3
"""Run the two local YAML examples from each routing guide in separate processes.

Only the publisher has a fixed UDP port. Use loopback in place of the example
addresses and a temporary TCP service in place of HTTPS. Neither process needs
administrator rights, an account, a relay or the other device's private key.
"""

import argparse
from hashlib import file_digest
import json
import multiprocessing
import os
from pathlib import Path
import re
import secrets
import socket
import time

from check_profile_paths import running
from check_tunnel_peers import (
    HOST,
    TIMEOUT,
    corduit_api,
    port,
    receive,
    require,
    socks_request,
)

GUIDES = Path(__file__).resolve().parents[1] / "wiki"
TARGETS = ("office.mesh", "100.64.7.1", "fd01:7::1")
SIZE = 32771


def profile(template, private, public, ingress):
    template, own = re.subn(r"<[^<>\n]*node_key>", private, template)
    template, peer = re.subn(r"<[^<>\n]*public_key>", public, template)
    require(
        own == peer == template.count("socks-port: 17890") == 1,
        "unexpected mesh template",
    )
    return template.replace("socks-port: 17890", f"socks-port: {ingress}")


def status(call):
    end = time.monotonic() + TIMEOUT
    while True:
        try:
            result = call("mesh_status", {"tag": "private"})
        except RuntimeError as error:
            if "inactive or starting" not in str(error) or time.monotonic() >= end:
                raise
            time.sleep(0.02)
        else:
            require(
                not result["derp_regions"]
                and not result["turn_relay"]
                and not result["mapped"],
                "unexpected relay or external mapping",
            )
            return result


def verify_peer(state, public, endpoint):
    (peer,) = state["peers"]
    require(
        peer["public_key"] == public and peer["session_valid"], "no authenticated peer"
    )
    require(
        not peer["selected_derp"] and peer["direct_endpoint"] == endpoint,
        "wrong peer endpoint",
    )


def publisher(pipe, library, template, client, origin):
    with pipe:
        call = corduit_api(library)
        keys = call("generate_mesh_key")
        source = profile(template, keys["node_key"], client, port())
        require(
            source.count("127.0.0.1:443") == source.count("listen-port: 42000") == 1,
            "unexpected published service or listen port",
        )
        source = source.replace("127.0.0.1:443", f"{HOST}:{origin}")
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as reservation:
            reservation.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            reservation.bind(("::", 0))
            udp = reservation.getsockname()[1]
            source = source.replace("listen-port: 42000", f"listen-port: {udp}")
        with running(call, source):
            state = status(call)
            require(
                state["listen_v4"] == state["listen_v6"] == udp,
                "expected two UDP listeners",
            )
            require(
                state["peers"][0]["direct_endpoint"] is None,
                "publisher already has an endpoint",
            )
            pipe.send((keys["public_key"], udp))
            require(pipe.poll(4 * TIMEOUT), "missing client completion")
            verify_peer(status(call), client, pipe.recv())


def transfer(ingress, service, host):
    with socket.create_connection((HOST, ingress), timeout=TIMEOUT) as client:
        socks_request(client, 1, (host, 8443))
        up, down = secrets.token_bytes(SIZE), secrets.token_bytes(SIZE)
        client.sendall(up)
        with service.accept()[0] as server:
            server.settimeout(TIMEOUT)
            require(receive(server, SIZE) == up, "incorrect service upload")
            server.sendall(down)
            server.shutdown(socket.SHUT_WR)
            require(
                receive(client, SIZE) == down and client.recv(1) == b"",
                "incorrect download or missing FIN",
            )


def trial(library, call, server, client, host):
    ctx = multiprocessing.get_context("spawn")
    keys = call("generate_mesh_key")
    parent, child = ctx.Pipe()
    with parent, child, socket.create_server((HOST, 0)) as service:
        service.settimeout(TIMEOUT)
        worker = ctx.Process(
            target=publisher,
            args=(child, library, server, keys["public_key"], service.getsockname()[1]),
        )
        worker.start()
        child.close()
        try:
            require(parent.poll(TIMEOUT), "publisher did not start")
            public, udp = parent.recv()
            endpoint = f"{host}:{udp}"
            ingress = port()
            source = profile(client, keys["node_key"], public, ingress)
            addresses = '["192.0.2.10:42000", "[2001:db8::10]:42000"]'
            require(
                source.count(addresses) == 1 and "listen-port:" not in source,
                "unexpected client endpoints",
            )
            with running(call, source.replace(addresses, json.dumps([endpoint]))):
                for target in TARGETS:
                    transfer(ingress, service, target)
                state = status(call)
                verify_peer(state, public, endpoint)
                local_port = state["listen_v4" if host == HOST else "listen_v6"]
                parent.send(f"{host}:{local_port}")
                worker.join(TIMEOUT)
                require(
                    worker.exitcode == 0,
                    "publisher failed to verify the client path or stop",
                )
        finally:
            if worker.is_alive():
                worker.terminate()
                worker.join(TIMEOUT)
            worker.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", type=Path, required=True)
    library = parser.parse_args().library.resolve(strict=True)
    with library.open("rb") as binary:
        print(file_digest(binary, "sha256").hexdigest(), library.name, flush=True)
    os.environ.setdefault("RUST_LOG", "warn")
    call = corduit_api(library)
    for name in ("Paths-and-Mesh.md", "Paths-and-Mesh.zh-CN.md"):
        text = (GUIDES / name).read_text(encoding="utf-8")
        server, client = re.findall(
            r"^```yaml\n(socks-port: .*?)^```$", text, re.M | re.S
        )
        for family, host in [(4, HOST), (6, "[::1]")]:
            trial(library, call, server, client, host)
            print(
                json.dumps(
                    dict(
                        guide=name,
                        udp_family=family,
                        tcp_targets=TARGETS,
                        bytes_each_way=SIZE,
                        server_fin=True,
                    )
                ),
                flush=True,
            )


if __name__ == "__main__":
    main()
