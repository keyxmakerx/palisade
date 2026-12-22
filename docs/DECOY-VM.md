# Run the decoy in its own VM

A VM gives the decoy its own kernel, so a break-out has to beat the hypervisor
too. It costs reserved memory and some setup. Pick it when the decoy would
otherwise share a host with things you care about, or before you
**Allow the internet**. Without a VM, gVisor on a spare host is the next best;
see [DECOY-SERVICE.md](DECOY-SERVICE.md).

Palisade does not create the VM. You make it once; the decoy inside is the
same container and compose file.

## 1. Make the VM

| Setting | Value | Why |
|---|---|---|
| vCPU | 2 | the preflight advises against 1 |
| Memory | 2 GB, fixed | under 1 GB free is a warning, under 512 MB a stop |
| Disk | 16 GB | the preflight wants 5 GB free |
| OS | a current minimal Debian or Ubuntu Server | kernel 5.15 or newer, Docker packages |
| Network | **bridged**, its own address, ideally its own VLAN | see below |
| Shared folders, clipboard, USB, PCI passthrough | none | each is a way out of the VM |

Use bridged networking, not the hypervisor's NAT. Behind NAT every visitor
seems to come from the hypervisor's address, so alerts name the wrong machine
and a ban would hit the hypervisor.

Give the VM nothing of value: no real data, no SSH keys that open other hosts,
no password used elsewhere, and no Palisade agent enrolled from another host's
image. Name it like an ordinary server.

Where to click:

| Host | Create it in | Bridged network |
|---|---|---|
| Proxmox VE | Create VM | bridge `vmbr0`, set a VLAN tag if you have one |
| Unraid | VMs > Add VM | network source `br0` |
| Synology | Virtual Machine Manager | the default external switch |
| Linux with libvirt | `virt-install` or virt-manager | a host bridge, not `default` (that one is NAT) |

## 2. Fence it in

The decoy only ever connects to Palisade. Enforce that **outside** the VM, on
the hypervisor or the router, so a decoy that is taken over can't lift the rule.

| Direction | Allow | Block |
|---|---|---|
| Out of the VM | Palisade's address and port; DNS, time and package mirrors | everything else on your LAN |
| Into the VM | the decoy port; SSH from your admin machine only | the rest |

On Proxmox VE, put this in `/etc/pve/firewall/<VMID>.fw`, with your own
addresses (here Palisade is `192.168.1.5:8443`, the router `192.168.1.1` and
the admin machine `192.168.1.20`):

```ini
[OPTIONS]
enable: 1
policy_in: DROP
policy_out: DROP

[RULES]
IN ACCEPT -p tcp -dport 8081
IN ACCEPT -source 192.168.1.20 -p tcp -dport 22
OUT ACCEPT -dest 192.168.1.5 -p tcp -dport 8443
OUT ACCEPT -dest 192.168.1.1 -p udp -dport 53
```

The rules work only when the firewall is on in three places: Datacenter, this
VM's options, and the VM's network device. Updates need more: allow web access
out while you install and update, then take it away again.

## 3. Install Docker and gVisor in the VM

Install Docker from its own packages, rootful (rootless hides client
addresses). gVisor is still worth having inside a VM. Use the `systrap`
platform as in [DECOY-SERVICE.md](DECOY-SERVICE.md#gvisor): it needs no nested
virtualisation, and gVisor's own guide recommends it over KVM inside a VM.

## 4. Start the decoy

1. **Traps > Decoy service > Add a decoy.** Leave **Runs on** empty, or pick the
   VM if it has its own Palisade agent.
2. In the VM, follow the steps the page shows: token, compose file, preflight, start.
3. The preflight should say **Recommended**. The VM's one address counts as
   shared if other services listen on it, which is only a warning.
4. **Turn on**, then open `http://<vm address>:8081/` from another machine. The
   visit counts under **requests**.

## 5. Check the fence

From inside the VM (`nc` is in `netcat-openbsd`):

```sh
nc -zvw3 192.168.1.5 8443   # Palisade: should connect
nc -zvw3 192.168.1.1 443    # the router's admin page: should time out
nc -zvw3 192.168.1.20 22    # any other machine: should time out
```

If the second or third connects, fix the rules before turning the decoy on.

## Looking after it

- Take a snapshot after setup. After a strong alert that worries you, roll back
  to it, then use **New token** and **New persona**.
- Keep the guest, Docker, runsc and the hypervisor updated, and re-run the
  preflight afterwards.
- Never attach a backup share or a management network to this VM.
