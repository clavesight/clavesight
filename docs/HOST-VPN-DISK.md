# Host scan: VPN and disks

What `clavesight host` says about VPN software and settings, encrypted disks
and the TPM (the security chip).

### VPN software and settings

**VPN software and settings** (Linux and FreeBSD) give the machine a **VPN**
answer of its own, beside TLS and SSH. The answer is made of two kinds of
find, as TLS and SSH are: the **software** and the **settings**.

The software is strongSwan and Libreswan, found by their daemons or their
packages (a version comes from the package). Each is a part of its own,
judged by its version: it can do ML-KEM only from strongSwan 6.0 and
Libreswan 5.4 (5.4.2 for the fix of CVE-2026-115846), and Libreswan refuses
it in FIPS mode. A machine with an old strongSwan is therefore *not ready*
even before a connection is set up. Like a library, a copy that nothing runs does
not count when every running program was seen and another copy is in use.
WireGuard has no software to judge: it uses X25519 whatever its version.
OpenVPN and the mesh VPNs are not yet looked for on the machine.

The settings are what follows. A network scan sees a VPN only where it
listens; a gateway or laptop that only connects out shows nothing to it,
yet its traffic can be recorded just the same. Only files are read: no
program is run, and private keys are never read, only whether a setting
is there. The VPN SETTINGS section lists each connection or tunnel, the
file it is in and its answer:

- **strongSwan** (`swanctl.conf` and its `conf.d` folder in
  `/etc/swanctl`, `/etc/strongswan/swanctl` or `/usr/local/etc/swanctl`,
  and the older `ipsec.conf`) and **Libreswan** (`ipsec.conf` and what it
  includes, such as `/etc/ipsec.d/*.conf` and, on Red Hat systems, the
  crypto policy's settings). A connection is *ready* only if every IKE
  proposal it allows **requires** ML-KEM, for example strongSwan's
  `ecp256-ke1_mlkem768` or Libreswan's `;addke1=ml_kem_768`. ML-KEM that is
  only optional (`ke1_none`, `+none`, or alongside a classical choice) is
  *not ready*, as a peer without it is still accepted. The same applies to a connection
  with no proposals of its own: neither program's default proposals
  include ML-KEM (checked with strongSwan 6.0.6 and Libreswan 5.4.2), and
  neither does Red Hat's crypto policy for Libreswan. Also *not ready*:
  IKEv1; a connection that accepts IKEv1 as well as IKEv2; strongSwan's
  `ipsec.conf` with an `ike=` list that does not end with `!` (strongSwan
  then adds its default proposals); and Libreswan in FIPS mode, which
  refuses ML-KEM and does not load the connection (strongSwan in FIPS mode
  accepts it). For Libreswan the installed version counts too: ML-KEM came
  in 5.4, and 5.4 and 5.4.1 let a peer skip an additional key exchange
  (CVE-2026-115846, fixed in 5.4.2). The key exchanges a connection names
  are classified by the policy, like a network scan's. The ESP (traffic)
  proposals are listed but do not change the answer: the traffic's keys
  come from the IKE exchange.
- **WireGuard** (wg-quick's `/etc/wireguard/*.conf` or
  `/usr/local/etc/wireguard`, systemd-networkd's `.netdev` files and
  NetworkManager's connections). WireGuard always uses X25519, which a
  quantum computer could break, so a tunnel is *ready* only if every peer
  has a **pre-shared key**, which is mixed into the keys. This holds only
  if the pre-shared key was itself shared safely, which the files cannot
  show. A key that NetworkManager keeps outside the file (with an agent)
  gives *unknown*. A key added after start-up (`wg set`, a `PostUp`
  command) is not seen. This matters for tools that make WireGuard
  post-quantum by agreeing a fresh pre-shared key while the tunnel runs,
  such as Rosenpass or Mullvad's quantum-resistant tunnels: the key is
  never written to a file, so such a tunnel is reported *not ready* even
  though it is protected. Check those tunnels by hand.

These files are usually readable by root only. Without root, a folder or
file that cannot be read makes the VPN answer *unknown*, and says so.
NetworkManager keeps every connection root-only, network cards included,
so those are only mentioned in a note and do not change the answer.
Windows is not looked at yet (its WireGuard keeps its settings encrypted).

It is worked out from facts only, so a policy file does not change it.
Libgcrypt, Nettle and liboqs are building blocks, not TLS stacks, and
are not counted.

- **VPN software and settings** (Linux and FreeBSD): the strongSwan and
  Libreswan found and whether each can do ML-KEM, each strongSwan and
  Libreswan connection, with its IKE proposals and whether they require ML-KEM, and
  each WireGuard tunnel, with whether every peer has a pre-shared key (see
  "VPN software and settings" above);

### TPM

**TPM.** On Linux, Windows and FreeBSD the report names the security chip: version,
maker, vendor string (the nearest thing to a model) and firmware. It is for
information and changes no answer; it is also in the readiness report
(`tpm` in CSV and JSON). On Linux, a TPM 2.0's maker and firmware need root.
FreeBSD needs root, and its `tpm` driver loaded (`kldload tpm`; it is not
loaded by default). Without it the report says that a TPM is attached but
could not be asked, if the machine's firmware lists one (as shown by
FreeBSD's `devinfo`).
Clavesight only reads these properties; it does not list or use keys.

### Disk encryption

**Disk encryption** (LUKS on Linux, BitLocker on Windows). The report lists each encrypted
volume, its cipher and how it can be unlocked, and gives a separate
**data at rest** answer: "no" if a volume can be opened using public-key
cryptography, which someone holding a copy of the disk could one day
break. Each public-key unlock method has the policy's verdict beside it.
The report also says how many encrypted disks were found, and how many
disks could not be read (run as root to read them all).

| Unlocked by | Public-key cryptography? |
| --- | --- |
| passphrase, key file or recovery key | no |
| FIDO2 token | no |
| TPM 2.0 | no |
| TPM 1.2 (BitLocker) | **yes**: it seals the key with RSA-2048 |
| TPM 1.2 with a PIN or startup key, or TPM version unreadable | unknown |
| network unlock (Clevis and a Tang server) | **yes** |
| smart card (PKCS #11) | **yes** |
| BitLocker certificate: smart card or data recovery agent | **yes** |
| BitLocker Network Unlock | **yes** |
| BitLocker Active Directory account or group | unknown |

For a BitLocker certificate the report also gives the certificate's
thumbprint and the key's algorithm and size (for example RSA-3072), where
Windows says them.

A TPM 1.2's private key stays in the chip, and its public half is not
stored on the disk, so the risk is lower than for network unlock; it still
relies on RSA.

One such method is enough to expose a volume, even if it also has a
passphrase. A BitLocker volume with protection switched off (suspended)
is "no" too: its key is on the disk for anyone to read. If network unlock is combined with something else so that
both are needed, it does not count. **Run as root or administrator**:
without it Linux lists only open volumes, as "unknown", and Windows says it
could not check. For BitLocker, Clavesight runs Windows' own PowerShell to
ask for each volume's cipher and kinds of unlock; where PowerShell is
restricted the answer is "unknown". Only the cipher and the kinds of
unlock are recorded: no keys, passwords, salts or server addresses. It does
not change the TLS or SSH answers.

## Next

- - [Scan this machine](HOST.md): run the scan and read the summary.
- [Certificates and keys](HOST-CERTIFICATES.md): what proves who a machine is.
