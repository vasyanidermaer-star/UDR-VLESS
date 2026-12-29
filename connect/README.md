# UDR-VLESS connection workers

The existing Python supervisor owns the catalog, reviews, credentials, per-group WAN selection, port checks, rollback deadline and UniFi PBR bindings. The HTTPS process cannot grant itself packet-routing capabilities. Communication with the supervisor uses the existing locked project directory and bounded JSON requests. The web service has read access to application state and is still a trusted component.

The Linux worker consumes one typed configuration from standard input. It never accepts a shell command, executable path or an address for an arbitrary diagnostic URL from a profile. Its standard output contains bounded status, counters, probe stages and exit information. It opens only the assigned ports and loopback bridge. A standby has no listeners. WireGuard and AmneziaWG use separate userspace stacks. Hysteria 2 uses the official core library. The VLESS path keeps Xray and a local authenticated bridge. Nexus has its own verified client and versioned settings. No changes are made to global routing by these Go workers.

## Building and testing

Use a verified Go 1.27.5 toolchain. The build tool checks module hashes and runs go vet for Linux ARM64 and AMD64. To compare the workers byte for byte and generate disposable test programs outside the checkout, run these commands from the repository root on a development system.

```bash
fixtures=$(mktemp -d)
python3 -B tools/build_connect.py --check --tests "$fixtures"
python3 -B tools/build_nexus.py --check --fixtures "$fixtures"
```

Run integration tests only inside an offline, disposable Linux VM with root privileges, network namespaces, TUN, IPv6 and the verified Xray 26.11.9 executable. Use the architecture corresponding to the VM. The example uses AMD64.

```bash
export PYTHONPATH=.:tests XRAY_BIN=/opt/xray NEXUS_LAB="$fixtures/amd64/lab"
python3 -Bm unittest -v test_connections test_nexus test_nexus_module test_web_ipv4
unshare -n sh -ec 'ip link set lo up; exec "$1" -test.v' sh "$fixtures/amd64/connect.test"
unshare -n python3 -B tests/connections_netns.py
unshare -n python3 -B tests/diagnostics_netns.py
unshare -nm bash -ec 'mount --make-rprivate /; mount -t sysfs sysfs /sys; exec python3 -B tests/nexus_group_netns.py'
unshare -nm bash -ec 'mount --make-rprivate /; mount -t sysfs sysfs /sys; exec python3 -B tests/nexus_netns.py'
```

To rebuild without Nexus in a clean **disposable** checkout, omit both `vless/nexus-arm64` and `vless/nexus-amd64`, run `UDR_WITHOUT_NEXUS=1 bash tools/checksums.sh` and verify the resulting local installer. Keep the two connection workers. An installation with existing Nexus channels must be migrated before the module can be removed.

## Extending the worker

Add a typed entry in `vless/adapters.py` and define validation, redacted summaries, import, stable identity, export, capabilities and rendering in `vless/connection_engine.py`. Unknown options must survive export and prevent an unsafe start. Implement the supported stream and packet methods in the worker. Test actual forwarding, denial of internal addresses, transport failure, isolation and teardown before enabling a new type in the panel. Additional transport types require separate implementations.

The Nexus module is released independently from the worker. From a verified checkout, an authorized publisher with an existing offline Ed25519 key can create a signed directory outside the tree.

```bash
python3 -B tools/package_nexus.py --arch arm64 --sequence "$SEQUENCE" --key "$KEY_FILE" --out "$NEW_DIRECTORY"
```

Keep the signing key outside UDR-VLESS. Deliver the SHA-256 of the publisher DER public key over an independent channel. The administrator verifies the fingerprint and installs the module as described in [the operator guide](../docs/connections.md).

## References

The imports in `go.mod` and checksums in `go.sum` pin the implementation versions. See the [Hysteria client configuration](https://v2.hysteria.network/docs/advanced/Full-Client-Config/), [AmneziaWG implementation](https://github.com/amnezia-vpn/amneziawg-go), and the [Cloudflare](https://developers.cloudflare.com/1.1.1.1/ip-addresses/), [Google](https://developers.google.com/speed/public-dns/docs/using) and [Quad9](https://docs.quad9.net/services/) resolver addresses. The executable dependency inventory is included in [third-party notices](../docs/third-party-notices.txt).
