# Two FreeSBC nodes: active and standby

Two nodes means one active node behind a floating address pair and a standby where FreeSBC is started at takeover. Carriers, the switch and the clients see one FreeSBC: one public address, one private address, one gateway or endpoint per carrier, one account per registered trunk. The switch configuration ([`examples/switch/`](../examples/switch/README.md)) is the same with one node or two. FreeSBC targets small deployments, so the price is accepted: a switchover drops every call in progress, planned upgrades included.

FreeSBC does not elect, monitor or move addresses, and the two nodes never talk to each other. A failover manager (keepalived, for example) does that. This project ships no configuration for one.

```text
        Carriers, clients
               |
     floating public address           floating private address
               |                                  |
      [node A: FreeSBC running]  ------------ the switch
      [node B: FreeSBC stopped]   takes both addresses over
```

## Setting up the two hosts

- **Same config, floating addresses.** Both hosts have the same config file, environment file ([install.md](install.md#environment-file)), TLS files and FreeSBC version. `public.bind` (which defaults to `public.ip`) and `private.ip` are the floating pair, and move together. In the single-IP layout ([edge.md](edge.md#single-ip-host-behind-a-11-nat)) they are one address. `admin.listen` must be an address both hosts have, as loopback is. Each host keeps an address of its own for management.
- **The service is not enabled at boot on either node.** Skip the `systemctl enable --now freesbc` of [install.md](install.md#run-as-a-systemd-service) and run `systemctl disable freesbc`. `run` exits 1 when `public.bind` or `private.ip` is not on a local interface, and the shipped unit has `Restart=on-failure` with `RestartSec=5s`, so on a standby it would fail and retry every 5 s, and start by itself whenever the addresses arrived.
- **Config edits go to both nodes.** FreeSBC is not running on the standby, so a bad edit there would show only at takeover: run `freesbc check --deploy` on it after every edit, without `--local-addresses`, which fails without the addresses.
- **The network must be able to move the addresses.** VRRP needs a shared layer 2 network. Many public clouds do not carry it: use the provider's virtual IP or an API call, and behind a 1:1 NAT move the public address mapping too.
- **The switch leg** carries SIP and media in the clear. On an untrusted LAN run it over WireGuard or IPsec ([edge.md](edge.md#what-the-media-plane-can-and-cannot-protect)): `private.ip` is then the tunnel address, so the tunnel has to move with it and be up before FreeSBC starts.

## What the failover manager must do

- Move both addresses together, and never let both nodes hold them.
- On the node that takes them: add the addresses, announce them with gratuitous ARP (peers still hold the old MAC address), then `systemctl start freesbc`.
- On the node that gives them up: `systemctl stop freesbc` first, so the BYEs can still go out, then release the addresses. A node that lost them some other way must be stopped too: a running FreeSBC does not exit when its addresses go.
- Apply the health check to the active node only. FreeSBC is down on a healthy standby; a check that treats that as a fault would never promote it. The same goes for monitoring: `FreeSBCDown` in [`examples/prometheus/alerts.yml`](../examples/prometheus/alerts.yml) fires for every target of the job.
- Do not take the addresses back by itself when the old node returns: that is a second interruption.

## What a switchover costs

It costs what a restart costs ([install.md](install.md#restart-and-upgrade-on-one-node)), on the node that takes over:

- **Every call drops.** A planned stop sends a BYE to both ends. A node that dies sends none: the switch ends the call by its media timeout (`rtp-timeout-sec` on FreeSWITCH, `rtp_timeout` on Asterisk; keep it above the longest silence a far end can send), the far end by its own.
- **Bans, client bindings, carrier registrations, subscriptions and the drain state are lost.**
- **Clients register again.** WSS, TCP and TLS clients lose their connection, reconnect to the same address and register. A UDP phone cannot tell, and is unreachable until its next REGISTER: calls to it get `404` and its own calls are not admitted. FreeSBC returns the interval of the switch's `200 OK`; set `expires` there.
- **Registered trunks.** The Contact the carrier holds does not change: its token is deterministic. Until the switch registers again, a carrier INVITE to that Contact falls back to the hash pool with the Request-URI unchanged, so the dialplan sees the public address there, not the restored Contact.
- **The switch's health check** may have marked FreeSBC down in the gap; it stays down until the next successful ping.

In the Docker test below, the first call (switch to carrier) was answered 2 s after node A was killed. The script moved the addresses at once, so this leaves out the time a failover manager takes to notice the loss, which you add. It was measured only there.

Keep the same `edge.switch` and `edge.switch_drain` lists on both FreeSBC nodes, including during switch maintenance, so a takeover uses the same preferred switch pool.

## Planned switchover and upgrades

Pick a quiet time.

1. On the standby, install the new version or edit the config, and run `freesbc check --deploy`.
2. On the active node, `freesbc drain on -c /etc/freesbc/freesbc.yaml --wait 5m`: new carrier calls get `503`, client calls stay admitted, and the command returns when no call is left, or exits 6 at the deadline ([edge.md](edge.md#admission-and-abuse-controls)).
3. Have the failover manager switch over.
4. On the new active node, `freesbc status -c /etc/freesbc/freesbc.yaml --wait 60s`, then a test call on each path you use.
5. On the old node, now the standby with FreeSBC stopped, install the same version and config, and run `freesbc check --deploy`. Until then it is the way back: a second switchover returns to the old version.

## Tested

[`examples/switch/asterisk/test/run.sh`](../examples/switch/asterisk/test/run.sh), in Docker: two containers with the same config and UDP clients, addresses moved by the script. FreeSBC exits 1 on the node without the addresses; node A is killed during calls and the switch's media timeout ends them; both addresses go to node B, FreeSBC starts there, the client registers again by itself, and calls work from client to switch, switch to client, carrier to switch and switch to carrier with no change on the switch, client or carrier; a running FreeSBC that loses its addresses keeps running. Drain is exercised on one node in both switch tests.

**Not exercised:** a real failover manager (keepalived or other) and its detection time, two nodes holding the addresses at once, the planned switchover sequence as a whole, the systemd unit on a pair, a cloud virtual IP or address mapping, the single-IP layout, a switch leg over a tunnel, real carriers or clients, TCP, TLS, WSS or WebRTC clients across a takeover, and a takeover in front of FreeSWITCH.
