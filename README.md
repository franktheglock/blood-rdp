# blood-rdp

RDP tools written in [Blood](https://github.com/anomalyco/blood) 0.0.22, from the public protocol documents.

| Package | What it is |
|---|---|
| `vmrdpd` | RDP server for a QEMU virtual machine's console. Nothing to install in the guest, no guest network, works from the firmware screen on. |
| `rdp` | The protocol, without any I/O. |
| `native` | The only C: descriptor passing, OpenSSL, and FFmpeg (loaded only when H.264 is used). |

## Download

The [releases](https://github.com/franktheglock/blood-rdp/releases) have x86-64 Linux builds. Pick the one for your
distribution; each needs `libssl3` and, for H.264, that distribution's own `libavcodec`. Without FFmpeg the picture is
sent losslessly. Builds need an Intel Haswell or AMD Zen CPU or newer, except the `-baseline` ones for older machines.

## Build

    export PATH="$HOME/.blood/bin:$PATH"     # Blood 0.0.22, clang, lld, libssl-dev, libavcodec-dev
    blood test
    blood build vmrdpd.main -o vmrdpd-bin

## Serve a VM

Start QEMU with a D-Bus display and a QMP socket:

    qemu-system-x86_64 ... -qmp unix:vm.qmp,server=on,wait=off \
      -audiodev dbus,id=snd -display dbus,p2p=yes,audiodev=snd \
      -device ich9-intel-hda -device hda-output,audiodev=snd

    ./vmrdpd-bin --qmp vm.qmp --user admin --password-file pw --listen 127.0.0.1:3389

Connect with any RDP client. `vmrdpd --help` lists the options. For libvirt's `<graphics type='dbus'/>`, pass the
address from the running domain's XML as `--bus`.

**Text clipboard** needs a clipboard agent in the guest (`spice-vdagent`) and this on QEMU's command line:

    -device virtio-serial -chardev qemu-vdagent,id=vd,name=vdagent,clipboard=on \
    -device virtserialport,chardev=vd,name=com.redhat.spice.0

**Without any agent**, copy something at the client and press **Ctrl+Alt+V** in the VM. Text is typed (US layout).
Files arrive on a USB CD drive that is unplugged when you disconnect (2 GiB at most; needs `--qmp`).

**Files out of the guest** need the QEMU guest agent as well: pass its socket as `--agent`, copy files in the guest's
file manager, paste at the client.

## systemd and Proxmox VE

`dist/vmrdpd@.socket` and `dist/vmrdpd@.service` start the server on the first connection and let it exit 10 seconds
after the last. `dist/vmrdpd-pve` is a Proxmox hookscript with `enable VMID` and `disable VMID` commands.

    # or the binary from a release
    install vmrdpd-bin /usr/local/bin/vmrdpd && install -m644 dist/vmrdpd@.* /etc/systemd/system/
    install dist/vmrdpd-pve /var/lib/vz/snippets/ && /var/lib/vz/snippets/vmrdpd-pve enable 101

## Limits

- Not audited. Keep it on localhost, a VPN or a trusted network.
- Guests using OpenGL scanout (`gl=on`) are not supported.
- One client at a time; a new login takes over, as on a Windows desktop.
- Untested: VA-API encoding, a real Proxmox host, libvirt itself, and the Windows client (mstsc).

## License

[Apache License 2.0](LICENSE)
