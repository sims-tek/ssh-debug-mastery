# SSH Debug Mastery

A systematic playbook for debugging SSH connectivity issues, with a focus on
**post-quantum key exchange packet-size / MTU problems** that cause silent hangs
at `KEX_ECDH_REPLY`.

## The Problem

OpenSSH 10.x defaults to **`mlkem768x25519-sha256`** (ML-KEM-768 + X25519 hybrid
post-quantum key exchange). These key exchange messages are **~1250 bytes** —
too large for many tunnel/container MTUs (e.g., WSL2 `eth0` MTU=1200,
Tailscale/Docker/VPN interfaces).

When the path MTU is lower than the key exchange packet size, the server sends
`KEX_ECDH_REPLY`, it gets fragmented, fragments are lost silently, and the
client hangs indefinitely at:

```
debug1: expecting SSH2_MSG_KEX_ECDH_REPLY
[connection hangs here]
```

## The Fix

Remove the post-quantum KEX algorithms from `sshd_config`:

```bash
sudo sed -i 's|-mlkem768x25519-sha256,-sntrup761x25519-sha512,-sntrup761x25519-sha512@openssh.com|curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521|' /etc/ssh/sshd_config

sudo systemctl restart ssh
```

This forces the server to negotiate classical algorithms (`curve25519-sha256`,
`ecdh-sha2-nistp*`) with ~150-200 byte packets that fit any MTU.

## Contents

- [`SKILL.md`](SKILL.md) — Full pi agent skill: step-by-step debugging guide
- Covers: triage, auth checks, log analysis, MTU measurement, KEX comparison tables,
  server fix, client workaround, MTU tuning, and a real-world case study

## Client Workaround

If you can't modify the server:

```bash
ssh -o KexAlgorithms=curve25519-sha256 user@host
```

Or add to `~/.ssh/config`:

```
Host *
    KexAlgorithms -mlkem768x25519-sha256,-sntrup761x25519-sha512,-sntrup761x25519-sha512@openssh.com
```

## Compatible With

- pi coding agent (auto-discovers `SKILL.md` from `~/.pi/agent/skills/`)
- Claude Code, Codex, and other Agent Skills-compatible harnesses
- Standalone reference for any SSH troubleshooting

## License

MIT
