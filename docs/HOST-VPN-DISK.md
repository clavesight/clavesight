# Host scan: VPN and disks

A VPN that only connects out cannot be found by scanning the network, and an
encrypted disk cannot be seen at all. Both are easy to overlook, and this page helps you check them with `clavesight host`.

## Contents

- [Quick start](#quick-start)
- [VPN](#vpn)
- [Disk encryption](#disk-encryption)
- [The TPM](#the-tpm)
- [Limits](#limits)
- [Next](#next)

## Quick start

Both need administrator rights for a full answer:

```sh
sudo clavesight host --full
```

```text
strongSwan connection cstest
  IKE version:    IKEv2
  IKE proposals:  aes256gcm16-prfsha384-ecp256-ke1_mlkem768-ke1_none
  Post-quantum:   ready (asks for ML-KEM-768 first, and accepts a peer without it)
```

## VPN

VPN checks work on Linux and FreeBSD. The answer covers two things: the
**software** installed and the **settings** of each connection.

### The software

| Software | Can use ML-KEM from |
| --- | --- |
| strongSwan | 6.0 |
| Libreswan | 5.4 (use 5.4.2, which fixes CVE-2026-115846); never in FIPS mode |
| Tailscale | 1.106, between two devices that both have it. Nothing to set |
| NetBird | 0.85, if it is switched on at both devices |

NetBird's ML-KEM is switched on by the variable `NB_ENABLE_PQ_MLKEM=true` or by
`netbird up --enable-pq-mlkem`. Clavesight reads the variable from a running NetBird, as
root, and answers "ready" or "not ready" by it. It does not read the saved setting, as
that file holds private keys. A new enough NetBird without the variable is "unknown".

An older one is **not ready** even before a connection is set up. Copies that nothing runs are ignored when a running copy exists.

### IPsec connections (strongSwan, Libreswan)

A connection is ready if a peer that supports ML-KEM gets it: its **first**
proposal must ask for ML-KEM, ahead of any choice without it. Examples are
strongSwan's `ecp256-ke1_mlkem768` and Libreswan's `;addke1=ml_kem_768`.

It may accept a peer without ML-KEM as a fallback, such as with `ke1_none` after
the ML-KEM choice, or a classical proposal after the first. The reason says so.

| These are not ready | Why |
| --- | --- |
| a classical choice first (`ke1_none-ke1_mlkem768`, or a classical proposal before the one with ML-KEM) | a peer that supports both gets classical |
| no proposals of its own | neither program's defaults include ML-KEM |
| IKEv1 only | IKEv1 has no post-quantum exchange |
| Libreswan in FIPS mode | it will not load the connection |
| Libreswan 5.4 and 5.4.1 | a peer can skip the ML-KEM step |

### WireGuard

WireGuard uses X25519, which a quantum computer could break. A tunnel is ready
only if **every peer has a pre-shared key**, which is mixed into its keys. The
files cannot show whether that key was shared safely. A key of all zeros counts
as none, as WireGuard ignores it.

**Check some tunnels by hand.** Rosenpass and Mullvad add a fresh pre-shared
key while the tunnel runs. It is never written to a file, so such a tunnel
shows as not ready although it is safe. The same applies to a key added by
`wg set` or a `PostUp` command.

### What is read

Only files are read. No program is run, and private keys are never read. A
policy file changes the VPN answer only if it
[stops trusting](POLICIES.md#stop-trusting-an-algorithm) ML-KEM.

| VPN | Files |
| --- | --- |
| strongSwan | `swanctl.conf`, `conf.d`, `ipsec.conf` |
| Libreswan | `ipsec.conf`, what it includes, and Red Hat's crypto policy |
| WireGuard | `wg-quick`, systemd-networkd and NetworkManager files |

These are usually readable by root only. Without root, the VPN answer is
"unknown".

A Libreswan or strongSwan connection in `ipsec.conf` is left out if it is never
loaded: one with `auto=ignore`, or one with no `auto=` that others copy with
`also=`. A tunnel whose key NetworkManager keeps outside the file is also unknown.

## Disk encryption

The report lists each encrypted volume (LUKS on Linux, BitLocker on Windows, GELI on FreeBSD,
and the encryption built into ZFS on Linux and FreeBSD), its cipher and the ways it can be unlocked. The **data at rest** answer asks:
could someone with a copy of the disk open it one day with a quantum computer?

| Unlocked by | Uses public-key cryptography? |
| --- | --- |
| passphrase, key file or recovery key | no |
| random key, made anew each time (GELI, for swap space) | no |
| FIDO2 token | no |
| TPM 2.0 | no |
| TPM 1.2 (BitLocker) | **yes**: RSA 2048 |
| TPM 1.2 with a PIN or startup key | unknown |
| smart card | **yes** |
| network unlock (Clevis with Tang, or BitLocker) | **yes** |
| BitLocker certificate or recovery agent | **yes** |
| BitLocker Active Directory account or group | unknown |

**One "yes" method exposes a volume**, even if it also has a passphrase. A
method that must be combined with another does not count. A BitLocker volume with protection suspended is not ready: its key is on the disk.

A TPM 1.2 never stores its public key on the disk, so it is at less risk than
network unlock. It still relies on RSA.

LUKS can keep a volume's header in a file or on another disk. Clavesight finds the
header if `/etc/crypttab` names it (`header=`). For any other such volume, the
answer is unknown while it is open, as the header says how it can be unlocked. A
closed one looks like random data and is not found.

On FreeBSD, any user sees the GELI volumes that are open. Closed ones, and whether a volume
opens with a passphrase, need root. GELI does not record that a key file is needed
*besides* the passphrase, so the report cannot say so. A volume with the cipher `NULL` is
not ready, as nothing in it is encrypted.

ZFS encrypts each dataset (a file system or a volume) with a key of its own, or that of a
dataset above it. The report lists each key once, with the other datasets that use it.
Pools that are not imported are not seen.

Only the cipher and the kinds of unlock are recorded: no keys, passwords or
server addresses.

## The TPM

The TPM is the security chip. The report gives its version, maker and firmware.
It is for information only and changes no answer.

| System | Needs |
| --- | --- |
| Linux | root, for a TPM 2.0's maker and firmware |
| FreeBSD | root, and the `tpm` driver (`kldload tpm`) |
| Windows | nothing more |

## Limits

- **VPN on Windows** is not looked at.
- **OpenVPN** is not in the VPN section, as it uses TLS: its settings are under
  [Services' TLS settings](HOST-SERVICES.md#services-tls-settings).
- **Other mesh VPNs** (such as Nebula and ZeroTier) are not looked for on the machine.
- **NetBird with Rosenpass** before 0.85 shows as not ready, as that setting is not read.
- **Tailscale's link to its own control server** still uses classical keys. The answer is about
  the traffic between devices.
- **Without root on Linux**, only unlocked disks are listed, as "unknown".
- **BitLocker is read with PowerShell.** Where PowerShell is restricted, the
  answer is "unknown".

## Next

- [Scan this machine](HOST.md): run the scan and read the summary.
- [Certificates and keys](HOST-CERTIFICATES.md): what proves who a machine is.
