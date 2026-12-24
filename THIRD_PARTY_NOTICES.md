# Third-party notices

The source archives and their SHA-256 checksums are in [sources](sources). The Dockerfiles show how the binaries are built. See the upstream headers for file-specific notices.

| Component | Source and notices |
| --- | --- |
| libubox `7dd12784` | [OpenWrt libubox](https://github.com/openwrt/libubox/tree/7dd12784) · [Copyright](licenses/libubox-copyright.txt) |
| ubus `24864e78` | [OpenWrt ubus](https://github.com/openwrt/ubus/tree/24864e78) · [Copyright](licenses/ubus-copyright.txt) · [LGPL-2.1 text](licenses/LGPL-2.1.txt) |
| usteer `1d6524c6` | [OpenWrt usteer](https://github.com/openwrt/usteer/tree/1d6524c6) · [GPL-2.0 text](licenses/GPL-2.0.txt) |
| OpenSSH client | [Alpine package and source](https://pkgs.alpinelinux.org/package/v3.25/main/x86_64/openssh-client-default) · [OpenSSH licence](licenses/openssh-LICENCE.txt), included in the observer image |
| Python | [Alpine package and source](https://pkgs.alpinelinux.org/package/v3.25/main/x86_64/python3) · [Python licence](licenses/python-LICENSE.txt), included in both images |

The local ubus compatibility patch and usteer station-age patch follow the upstream terms of their affected files. An optional local MAC-vendor index can be generated from the IEEE Registration Authority data. [Vendor guide](data/README.md)

The two patched upstream files include the modification date. The exact upstream source tarballs, patches and instructions in the observer Dockerfile accompany the release source. When redistributing the resulting images, make the corresponding sources available with the binaries under their applicable terms. The separately deployed AP agent carries the RoamWatch Required Notice and license URL in its source headers.

The optional AP TLS receiver uses the Alpine py3-cryptography package
(cryptography, Apache-2.0 OR BSD-3-Clause). See https://cryptography.io/en/latest/
and the [BSD license](licenses/cryptography-BSD.txt) included in the monitor image.

The private AP lab variant in openwrt/events stages the pinned usteer source
in a separate SDK build directory. The OpenWrt packages feed lists usteer
under GPL-2.0-only. Preserve upstream attribution and source obligations.
This development checkout does not grant redistribution rights for a combined
experimental binary. See docs/ap-events.md before any packaging outside the lab.
