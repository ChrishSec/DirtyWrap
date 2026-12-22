# DirtyWrap PoC

Local privesc for **CVE-2026-145930** (Dirty Wrap). Uses kTLS to stomp `/bin/su` in the page cache and exec it for root. Memory only — disk `su` stays untouched.

Repo: **https://github.com/ChrishSec/DirtyWrap**

## Demo

Unprivileged `user` → compile → `./dirtywrap` → root:

![DirtyWrap PoC on a vulnerable host](PoC.png)

## Usage

Needs **gcc**, **pthread**, Linux **x86_64**, vulnerable kernel, and the `tls` module (PoC loads it via bonding if needed).

Clone and build:

```bash
git clone https://github.com/ChrishSec/DirtyWrap.git
cd DirtyWrap
gcc -O2 -pthread dirtywrap.c -o dirtywrap
```

Run as a normal user:

```bash
./dirtywrap
```

Restore cached `su` after testing (root):

```bash
echo 3 > /proc/sys/vm/drop_caches
```

## Results

- **`root shell`** — chain worked; you're in via patched-in-cache `su`.
- **`hang / no progress`** — probably patched, or `tls` didn't come up.
- **`race path`** — older vuln kernels without `splice_to_socket`; may take a few runs.

ARM/other arches aren't covered here — different shellcode.

## About CVE-2026-145930

Kernel kTLS bug: splice file data into an open TLS record, `send` with `MSG_MORE`, bad cursor → write into read-only file's page cache. Local only.

Upstream fix landed in stable lines like **6.1.195**, **6.6.165**, **6.12.122**, **6.18.68**, **7.3.9** — your distro may differ; check the package you actually run.

- [Technical overview](docs/CVE-2026-145930_DirtyWrap_Technical_Overview.md)
- [Red Hat](https://access.redhat.com/security/cve/cve-2026-145930)
- [Ubuntu](https://ubuntu.com/security/CVE-2026-145930)
- [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-145930)

## Disclaimer

Use only on systems you own or have permission to test. Don't point this at random hosts. I'm not liable for misuse.

## License

**GNU GPL v3** — see [LICENSE](LICENSE).

## Author

Developed by [ChrishSec](https://github.com/ChrishSec/DirtyWrap).

Feel free to fork, modify, or contribute.

Contact: [Telegram](https://t.me/ChrishSec)
