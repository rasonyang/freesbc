# Security policy

## Reporting a vulnerability

Report it privately: [open a private report](https://github.com/rasonyang/freesbc/security/advisories/new).
Do not open a public issue or pull request for it. Only the maintainer sees the
report until an advisory is published.

Report privately anything that lets someone on the public side, or a carrier:

- crash FreeSBC or stop its calls;
- place a call, or reach the switch, without being admitted;
- take over, listen to or redirect another party's call or registration;
- be treated as the switch, or get a credential, key or password hash.

A hardening idea or a defect without such an effect can be a public issue. If
you are not sure, report it privately.

## What to include

- The version (`freesbc version`) and the parts of the config that matter.
- What an attacker sends, from where, and what happens.
- Steps, a test or a packet capture that reproduces it.

Remove passwords, keys, phone numbers and addresses of real systems. If a tool
or an AI agent found it, reproduce it yourself first: a report without a
reproduction may be closed.

## What to expect

- FreeSBC is maintained on a best-effort basis, with no guaranteed response
  time and no bounty.
- Fixes go into the next release. Only the latest release is supported, and
  older ones get no backports.
- The advisory is published once a release with the fix is out. It credits you
  if you want that.

## Not a vulnerability

- Behaviour described in [Known limitations](docs/edge.md#known-limitations) or
  [Deployment assumptions](docs/design.md#142-deployment-assumptions-not-all-enforced-by-the-code).
- Anything that needs root, the config file or access to the private LAN.
- A switch that is not set up as in
  [Switch-side requirements](docs/edge.md#switch-side-requirements).
- Flooding a host with more traffic than it can take.

Test only on systems you own or may test, never on someone else's FreeSBC,
switch or carrier.
