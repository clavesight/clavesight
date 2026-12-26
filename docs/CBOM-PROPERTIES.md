# CBOM property names

CycloneDX has no field for some of what Clavesight finds. Those facts are in the
CBOM as `properties`: a name that starts with `clavesight:`, and a value in plain
text. This page lists every name, for anyone who reads a CBOM with their own
tools. [The CBOM](CBOM.md) explains the rest of the file.

## Contents

- [Reading them](#reading-them)
- [The file and its results](#the-file-and-its-results)
- [Servers and clients](#servers-and-clients)
- [TLS and SSH](#tls-and-ssh)
- [VPNs and other protocols](#vpns-and-other-protocols)
- [Machines](#machines)
- [Software on a machine](#software-on-a-machine)
- [Certificates and keys](#certificates-and-keys)
- [Next](#next)

## Reading them

A property looks like this:

```json
{ "name": "clavesight:starttls", "value": "smtp" }
```

- **A name can appear more than once** in a component, once for each value.
- **A name is left out** when there is nothing to say.
- **The value is for people.** Use the JSON report, described in
  [the results schema](SCHEMA.md), if your program needs each part separately.

Leave out `clavesight:` when you look a name up below.

## The file and its results

| Name | What it holds |
| --- | --- |
| `results-file` | the results file that a CBOM of everything was made from |
| `failed-target` | a server that could not be scanned, and why |
| `saved-at` | when the result was saved |
| `scanned-from` | the name of the computer that ran the scan |
| `site` | the label given with `--site NAME` |
| `servers-linked-to-hosts` | how many servers were matched to a scanned machine |
| `role` | what a component is: `client` or `host`, or the part a Windows system file plays |
| `note` | something worth knowing |
| `problem` | something the scan could not do |

## Servers and clients

| Name | What it holds |
| --- | --- |
| `ip-address` | the address scanned, or an address of the machine |
| `protocol-detection` | how the protocol was found |
| `starttls` | the protocol that TLS was started in, such as `smtp` |
| `https-check` | what the web server said to one request |
| `redirect-target` | the server that a redirect led to, if it was scanned too |
| `quic-scan` | the HTTP/3 service that was scanned with the web server |
| `runs-on` | the scanned machine that the server or client runs on, and how that was told |
| `client-port` | the port a client connected from |
| `listening-on` | the address where Clavesight listened for the client |

## TLS and SSH

For a server the values are `yes` or `no`, and for a client `offered` or
`not offered`, for the first five.

| Name | What it holds |
| --- | --- |
| `extended-master-secret` | whether session keys are tied to the whole handshake |
| `secure-renegotiation` | whether keys can be changed safely during a connection |
| `encrypt-then-mac` | whether data is encrypted before it is given a checksum |
| `session-tickets` | whether a client can resume a session with a ticket |
| `ocsp-stapling` | whether the server sends proof that its certificate is not revoked |
| `compression` | TLS compression, which should be off |
| `alpn-protocol` | a protocol the client asked for inside TLS, such as `h2` |
| `server-name-requested` | the host name the client asked for |
| `iana-id` | the registered number of an algorithm |
| `primitives` | the basic algorithms that something is made of |
| `server-banner` | the SSH server's first line, with its software |
| `client-banner` | the SSH client's first line |
| `ssh-feature` | an SSH protection that is not an algorithm, such as strict key exchange |
| `ssh-compression` | a compression method offered |
| `ssh-encryption-direction` | a cipher offered in one direction only |
| `ssh-mac-direction` | a MAC (a checksum with a key) offered in one direction only |

## VPNs and other protocols

| Name | What it holds |
| --- | --- |
| `server-choice` | the algorithms an IKE server chose |
| `post-quantum-required` | whether an IKE server refuses a connection without ML-KEM |
| `post-quantum-chosen-when-offered-first` | whether an IKE server chooses ML-KEM when it is offered first |
| `certificate-requested` | whether an IKE server asked for a certificate |
| `ike-feature` | something else that the IKE server or client supports |
| `ikev1-transform` | a set of algorithms offered in the older IKEv1 |
| `key-exchange-sent` | the group an IKE client sent a key for |
| `vendor-id` | how the IKE client's software names itself |
| `ike-version` | the version in a VPN's settings |
| `ike-proposals`, `esp-proposals` | the algorithms in a VPN's settings, for the key exchange and for the data |
| `ike-proposals-set-in` | the file they are set in |
| `wireguard-peers` | how many peers a WireGuard tunnel has |
| `wireguard-peers-with-preshared-key` | how many of them also have a preshared key |
| `vnc-security-type` | a way to log in that a VNC server offers |
| `listener-reply`, `listener-version` | an Oracle listener's answer and version |
| `server-reply` | a PPTP server's answer |
| `vendor`, `host-name`, `firmware-revision` | what a PPTP server says about itself |

## Machines

| Name | What it holds |
| --- | --- |
| `os`, `os-id`, `architecture` | the operating system and the kind of processor |
| `machine-id` | an identifier of the machine, and where it came from |
| `administrator` | whether the scan ran as root or administrator, and could see everything |
| `disk-search` | the folders searched, how long that took and what could not be read |
| `package-manager` | what installs software there, such as `rpm` |
| `fips-mode` | whether the system allows only FIPS-approved cryptography |
| `crypto-policy` | the system-wide cryptography policy (Red Hat family) |
| `container-crypto-policy` | the policy of an image or a container, and whether OpenSSL follows it there |
| `crypto-policy-in` | on a component of such a policy, each image or container that it is for |
| `openssl-config` | an OpenSSL configuration file, and what it changes |
| `openssl-run-config` | one that running programs were told to use, and which programs |
| `gnutls-config` | GnuTLS's own settings file, and its settings that matter |
| `gnutls-container-config` | GnuTLS's settings file in an image or a container, and its settings that matter |
| `gnutls-run-config` | a GnuTLS settings file that running programs were told to use, and which programs |
| `node-run-option` | a running Node.js with an option that switches TLS 1.3 off, and the option |
| `openssl-container-config` | an `openssl.cnf` in an image or a container, or a file it includes, that rules out post-quantum key exchange, and how |
| `tls-setting` | a service's TLS setting, with its file and line |
| `listening-port-not-checked` | a port in use that was not checked, and why |
| `ssh-client-config`, `ssh-server-config` | an OpenSSH setting that matters |
| `cng-algorithms` | the algorithms Windows offers to programs |
| `cipher-suite` | a TLS cipher suite in Windows, and whether it is on |
| `schannel-side` | whether Windows' TLS settings are for the client or the server |
| `dotnet-framework` | the .NET Framework's TLS settings |
| `disk-unlock` | a way to unlock an encrypted disk |
| `tpm` | the security chip |
| `source` | the file, or the part of the system, that settings were read from |

## Software on a machine

| Name | What it holds |
| --- | --- |
| `path`, `other-path` | where it is, and where other copies are |
| `archive` | the Java archive that holds a library |
| `found-by` | how it was found |
| `identified-by` | how a library inside an archive was recognised |
| `package` | the package that installed it |
| `linked-by` | the programs that need the library: how many, and the first ten |
| `capability` | something it can do, such as ML-KEM key exchange |
| `capabilities-note` | why what a Java can do is not as its version suggests |
| `check` | a setting that was checked, with the result |
| `go-version`, `main-module` | for a Go program, the Go version and the name of its code |
| `uses-crypto-tls` | whether a Go program contains Go's TLS |
| `uses-openssl` | Red Hat's Go built the program to use OpenSSL |
| `crypto-module` | the FIPS module in a Go program |
| `default-godebug` | the Go settings built into the program |
| `running-godebug` | the Go settings a running copy was given |
| `running-golang-fips` | what `GOLANG_FIPS` does to a running copy: `on`, `off` or `not-set` |
| `running-in` | the containers seen running the program |
| `ssh-kex-algorithms` | the `KexAlgorithms` setting of an OpenSSH in an image or container, and the file it is in |
| `ssh-ciphers`, `ssh-macs` | its `Ciphers` and `MACs` settings in the same way, if they are set |
| `running-godebug-unchecked` | running copies whose settings could not be read |
| `image-type` | whether a Java is a full JDK or only runs programs |
| `artifact` | the name a Java library is published under |
| `security-provider` | a Java security provider, with its place in the order |
| `settings-file` | a Java settings file that was read |
| `running-setting` | a security setting a running Java was given |
| `tls-disabled-algorithms`, `certpath-disabled-algorithms` | what that Java refuses in TLS and in certificates |
| `follows-crypto-policy`, `crypto-policy-how` | whether that Java follows the system's policy, and how |
| `built-for`, `why` | the .NET Framework version a program was built for, and why that matters |

## Certificates and keys

| Name | What it holds |
| --- | --- |
| `certificate-der-base64` | the whole certificate |
| `certificate-source` | where a root came from, if the server did not send it |
| `issued-by` | the certificate that issued this one |
| `certificate-authority-key` | the key of the authority that signed an SSH host certificate |
| `machine-certificate` | a certificate the machine's services use, and where it is |
| `certificate-file`, `key-file` | a certificate or private key in a file |
| `store-certificate` | a certificate in another Windows store |
| `trust-store` | a list of trusted authorities |
| `container-trust-store` | the list in images or a container |
| `trusted-root` | an authority in such a list |
| `refused-cas` | how many authorities a list refuses on purpose |
| `software-signing-key` | a key trusted to sign packages |
| `kernel-key` | a key the Linux kernel trusts |
| `kernel-module-signing` | whether the kernel insists on signed modules |
| `secure-boot`, `secure-boot-key` | whether Secure Boot is on, and what it trusts |
| `ssh-authorized-keys` | how many SSH keys can log in, for how many users |
| `ssh-poor-authorized-keys` | a weak key among them |
| `ssh-authorized-authority` | an authority trusted to let SSH users in |

## Next

- [The CBOM](CBOM.md): what else is in the file, and how to make one.
- [The results schema](SCHEMA.md): the same facts, as separate fields.
