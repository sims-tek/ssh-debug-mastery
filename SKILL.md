---
name: ssh-mastery
description: |
  Debug SSH connectivity issues: verify sshd status, check auth methods, test key exchange,
  identify MTU/packet-size problems with post-quantum KEX algorithms (mlkem768x25519,
  sntrup761x25519), fix WSL2 eth0 MTU issues, and configure sshd KexAlgorithms.
  Use when SSH connections hang, time out, or fail at KEX_ECDH_REPLY.
---

# SSH Mastery — Troubleshooting Guide

A systematic playbook for debugging SSH connectivity issues, from basic checks to advanced
network-level diagnostics. Covers the real-world case where **post-quantum key exchange
packets exceed the path MTU**, causing silent hangs at `KEX_ECDH_REPLY`.

## Table of Contents

- [1. Triage: Is the Server Running?](#1-triage-is-the-server-running)
- [2. Check Authentication Methods](#2-check-authentication-methods)
- [3. Check Server Logs](#3-check-server-logs)
- [4. Reproduce the Hang](#4-reproduce-the-hang)
- [5. Identify Packet-Size / MTU Issues](#5-identify-packet-size--mtu-issues)
- [6. Fix: Remove Post-Quantum KEX Algorithms](#6-fix-remove-post-quantum-kex-algorithms)
- [7. Fix: Client-Side Workaround](#7-fix-client-side-workaround)
- [8. Fix: Underlying MTU](#8-fix-underlying-mtu)
- [Appendix: Algorithm Reference](#appendix-algorithm-reference)

---

## 1. Triage: Is the Server Running?

```bash
# Check sshd service
systemctl status ssh

# Check listening ports
ss -tlnp | grep ':22\b'

# Check sshd process
ps aux | grep sshd
```

**Expected:** `sshd: /usr/sbin/sshd -D [listener]` is running, listening on `0.0.0.0:22` and `[::]:22`.

---

## 2. Check Authentication Methods

```bash
# What auth methods does the server offer?
ssh -vvv -o PreferredAuthentications=none localhost 2>&1 | grep "Authentications that can continue"

# Check if user has authorized_keys
ls -la ~/.ssh/authorized_keys
cat ~/.ssh/authorized_keys

# Check if user has a password
passwd -S <username>   # P = password set, NP = no password, L = locked

# Check sshd_config auth settings
grep -E '^PasswordAuthentication|^PubkeyAuthentication|^KbdInteractiveAuthentication|^UsePAM|^PermitRootLogin' /etc/ssh/sshd_config
```

---

## 3. Check Server Logs

```bash
# Recent sshd logs via journalctl
journalctl -u ssh --no-pager | tail -30

# Look for specific patterns
journalctl -u ssh --no-pager | grep -E 'Failed|Accepted|Connection closed|Connection reset|preauth|invalid format'

# Watch logs live during connection attempt
journalctl -u ssh -f
```

**Key patterns:**
| Log message | Meaning |
|-------------|---------|
| `Connection closed by X [preauth]` | Client disconnected before auth |
| `Connection reset by authenticating user X [preauth]` | Client reset connection during auth |
| `Failed password for X from Y port Z ssh2` | Wrong password |
| `banner exchange: ... invalid format` | Garbled SSH banner (client issue) |
| `Accepted password for X from Y port Z ssh2` | Successful password auth |

---

## 4. Reproduce the Hang

Use verbose SSH to identify where the connection stalls:

```bash
# Basic verbose — shows which phase hangs
ssh -vvv -o ConnectTimeout=10 user@host

# With no auth (to see key exchange only)
ssh -vvv -o ConnectTimeout=10 -o PreferredAuthentications=none user@host

# Restrict to specific KEX algorithms
ssh -vvv -o ConnectTimeout=10 -o KexAlgorithms=curve25519-sha256 user@host
```

**The critical phase is `KEX_ECDH_REPLY`:**

```
debug3: send packet: type 30            ← client sends KEX_ECDH_INIT
debug1: expecting SSH2_MSG_KEX_ECDH_REPLY  ← client waits for server response
[connection hangs here]
```

If the connection **hangs** at `expecting SSH2_MSG_KEX_ECDH_REPLY`, the server's
key-exchange reply is not reaching the client. This is almost always a **packet-size / MTU
problem** when post-quantum KEX is involved.

If the connection **closes** with `Connection closed by X [preauth]`, the client is
actively disconnecting (auth failure, incompatible client, or policy block).

---

## 5. Identify Packet-Size / MTU Issues

### 5.1 Check Interface MTUs

```bash
ip link show | grep -E 'mtu|eth|tailscale'
cat /sys/class/net/eth0/mtu
cat /sys/class/net/tailscale0/mtu
```

**WSL2 often has a low `eth0` MTU** (e.g., 1200) inherited from the Windows host.

### 5.2 Measure Path MTU

```bash
# Find the exact path MTU to a remote host
for size in 1500 1400 1300 1200 1150 1100 1050 1000; do
  ping -M do -s $size -c 1 -W 2 <target-ip> 2>&1 | grep -q "1 received" \
    && echo "Payload $size ($((size+28)) total): OK" && break \
    || echo "Payload $size ($((size+28)) total): FAILS"
done
```

`-M do` = Don't Fragment. The largest payload that gets through reveals the path MTU.

### 5.3 Check Route

```bash
ip route get <target-ip>
```

Especially useful on WSL2 to see if traffic goes through `eth0` (host bridge) or `lo` (loopback).

### 5.4 Compare KEX Algorithm Packet Sizes

| Algorithm | Client msg (type 30) | Server reply (type 31) | Fits in 1200 MTU? |
|-----------|---------------------|----------------------|-------------------|
| `mlkem768x25519-sha256` | ~1150 B | ~1250 B | **No** ❌ |
| `sntrup761x25519-sha512` | ~1050 B | ~1100 B | Borderline ⚠️ |
| `curve25519-sha256` | ~50 B | ~150 B | **Yes** ✅ |
| `ecdh-sha2-nistp256` | ~70 B | ~180 B | **Yes** ✅ |

Post-quantum hybrid KEX (ML-KEM768 + X25519, or Streamlined NTRU Prime + X25519) produces
large key shares that **exceed typical tunnel/container MTUs** (1200-1280 bytes).

### 5.5 Test with Non-PQ Algorithms Only

```bash
# If this works but the default doesn't, it's a PQ packet-size issue
ssh -o KexAlgorithms=curve25519-sha256 -o HostkeyAlgorithms=ssh-ed25519 user@host
```

---

## 6. Fix: Remove Post-Quantum KEX Algorithms

### On the Server (sshd_config)

```bash
# Replace the default KEX list with classical algorithms only
sudo sed -i 's|-mlkem768x25519-sha256,-sntrup761x25519-sha512,-sntrup761x25519-sha512@openssh.com|curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521|' /etc/ssh/sshd_config

sudo systemctl restart ssh
```

**What this does:** Replaces the post-quantum algorithms (mlkem768x25519, sntrup761x25519)
in the `KexAlgorithms` line with classical ECDH/Curve25519 algorithms that produce small
key-exchange packets.

**Verify the fix:**
```bash
# Check that PQ algorithms are gone from the server's announcement
ssh -vvv -o PreferredAuthentications=none localhost 2>&1 | grep "peer server KEXINIT" -A 2
```

Expected — no `mlkem768` or `sntrup761` in the list:
```
KEX algorithms: curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,...
```

### Important Note About `-` Removal Syntax

The OpenSSH `KexAlgorithms -algo1,-algo2` removal syntax (`-` prefix) **only removes the
first algorithm** listed. If you need to remove multiple algorithms, use an explicit list
(comma-separated, no `-` prefix) instead.

---

## 7. Fix: Client-Side Workaround

If you can't modify the server, or you're connecting to someone else's server:

```bash
ssh -o KexAlgorithms=curve25519-sha256 -o HostkeyAlgorithms=ssh-ed25519 user@host
```

Make it permanent by adding to `~/.ssh/config`:

```
Host *
    KexAlgorithms -mlkem768x25519-sha256,-sntrup761x25519-sha512,-sntrup761x25519-sha512@openssh.com
```

Or for a specific host:

```
Host my-server
    HostName <server-ip-or-hostname>
    User <username>
    KexAlgorithms curve25519-sha256
    HostkeyAlgorithms ssh-ed25519
```

---

## 8. Fix: Underlying MTU

If you want to fix the root cause rather than work around it:

### On WSL2

```bash
# Try increasing eth0 MTU (requires Windows host to support it)
sudo ip link set dev eth0 mtu 1400
```

### On the Windows Host

1. Open **Network Settings** → **Change adapter options**
2. Right-click your active adapter → **Properties**
3. Click **Configure** → **Advanced** tab
4. Find **MTU / Jumbo Packet** and set to **1400** or **1500**
5. Restart WSL2: `wsl --shutdown` then re-enter

### On Linux Native

```bash
# Check current MTU
ip link show

# Set a higher MTU
sudo ip link set dev eth0 mtu 1500

# Make permanent (adjust for your distro)
# Debian/Ubuntu: edit /etc/network/interfaces
# Netplan: edit /etc/netplan/*.yaml
```

---

## Appendix: Algorithm Reference

### Classical (small packet) KEX Algorithms
| Algorithm | Key size | Notes |
|-----------|----------|-------|
| `curve25519-sha256` | 32 B | Fast, modern, recommended |
| `curve25519-sha256@libssh.org` | 32 B | Legacy alias |
| `ecdh-sha2-nistp256` | 65 B | NIST P-256 |
| `ecdh-sha2-nistp384` | 97 B | NIST P-384 |
| `ecdh-sha2-nistp521` | 133 B | NIST P-521 |
| `diffie-hellman-group14-sha256` | 256 B | DH group 14 |
| `diffie-hellman-group16-sha512` | 256 B | DH group 16 |
| `diffie-hellman-group18-sha512` | 256 B | DH group 18 |

### Post-Quantum (large packet) KEX Algorithms
| Algorithm | Client share | Server share | Notes |
|-----------|-------------|-------------|-------|
| `mlkem768x25519-sha256` | ~1150 B | ~1250 B | ML-KEM-768 + X25519 hybrid |
| `sntrup761x25519-sha512` | ~1050 B | ~1100 B | NTRU Prime + X25519 hybrid |

### Host Key Algorithms
| Algorithm | Key size | Notes |
|-----------|----------|-------|
| `ssh-ed25519` | 32 B | Fast, modern, recommended |
| `ecdsa-sha2-nistp256` | 65 B | NIST P-256 |
| `rsa-sha2-256` | 256-512 B | RSA 2048+ |
| `rsa-sha2-512` | 256-512 B | RSA 2048+ |

### Useful SSH Debugging Switches

| Switch | Purpose |
|--------|---------|
| `-v` | Verbose (basic) |
| `-vv` | Verbose (more) |
| `-vvv` | Verbose (maximum) |
| `-o ConnectTimeout=<sec>` | Connection timeout |
| `-o PreferredAuthentications=none` | Skip auth, just test key exchange |
| `-o KexAlgorithms=<list>` | Restrict KEX algorithms |
| `-o HostkeyAlgorithms=<list>` | Restrict host key algorithms |
| `-o StrictHostKeyChecking=no` | Skip host key confirmation |
| `-o BatchMode=yes` | Non-interactive (no password prompt) |

---

## Real-World Case Study

**Symptom:** `ssh <user>@<server-ip>` hangs at `expecting SSH2_MSG_KEX_ECDH_REPLY` from one
Tailscale node (a Linux VM) but works fine from another (Windows workstation).

**Environment:** The target machine runs OpenSSH 10.x inside **WSL2** on Windows.
Tailscale is installed both in WSL2 and on Windows.

**Root cause chain:**
1. WSL2's `eth0` MTU = 1200 (inherited from Windows host's network adapter)
2. Path MTU between the two Tailscale nodes ≈ 1128 bytes
3. OpenSSH 10.x defaults to `mlkem768x25519-sha256` hybrid PQ key exchange
4. ML-KEM768 key exchange messages are ≈ 1250 bytes — **too large for the path MTU**
5. The server sends `KEX_ECDH_REPLY`, it gets fragmented, fragments are lost silently
6. Client hangs indefinitely waiting for the reply

**Fix:** Removed PQ KEX algorithms from `sshd_config` so the server negotiates
`curve25519-sha256` instead. Key exchange packets dropped to ~150 bytes, fitting cleanly
through the path MTU. Connection succeeded immediately.

**Bonus discovery:** Tailscale SSH (`SSH-2.0-Tailscale`) also has a bug where large
KEXINIT packets (with many host key algorithms) cause similar hangs. Restricting
`HostkeyAlgorithms=ssh-ed25519` on the client side works around it.

---

*Skill version 1.0 — Created from real-world SSH debugging session on 2026-06-11.*
