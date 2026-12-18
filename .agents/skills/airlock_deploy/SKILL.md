---
name: airlock_deploy
description: >-
  Deploys, provisions, and manages dedicated execution virtual machines using
  ~/.airlock/inventory/{vmhost}/{vm}/vm.yaml (or $AIRLOCK_INVENTORY_DIR) as the Single Source of Truth (SSOT).
  Enforces strict pre-requisite verification gates: refuses to deploy if the configuration does not exist
  or if verification fails. Automates SSH keypair creation, static DHCP reservation, golden-image cloning
  or cloud-init image seeding, virt-install execution, and systemd socket proxying.
---

# AirlockVM VM Deployment Skill (`airlock_deploy`)

The `airlock_deploy` skill automates provisioning, launching, and managing dedicated AirlockVM execution virtual machines specified in `~/.airlock/inventory/{vmhost}/{vm}/vm.yaml` (or `$AIRLOCK_INVENTORY_DIR`) as the SSOT, with `VM.md` as supplementary documentation. For the full 8-gate pre-flight engine (`airlock_preflight`) and MCP lifecycle tools, see [`docs/MCP_SERVER.md`](../../../docs/MCP_SERVER.md).

It provisions the guest virtual machine on the designated hypervisor (local KVM or remote physical host via SSH) and establishes zero-friction connectivity from your workstation.

---

## Directory Structure

```text
.agents/skills/airlock_deploy/
├── SKILL.md                          # Skill definition and reference
└── scripts/
    └── deploy_vm.py                  # Provisioning orchestrator and lifecycle engine
```

---

## Mandatory Pre-Requisite Gates

To prevent accidental deployments of unconfigured, malformed, or incomplete environments, `deploy_vm.py` **strictly enforces two pre-flight gates** before any network or hypervisor operation is attempted:

```mermaid
flowchart TD
    Start["Initiate Deployment (deploy_vm.py)"] --> Gate1{"Gate 1: Does vm.yaml exist in inventory/?"}
    Gate1 -- No --> Abort1["ABORT: Specification missing<br/>Run /airlock_inventory to discover & register"]
    Gate1 -- Yes --> Gate2{"Gate 2: Does verify_config pass (exit code 0)?"}
    Gate2 -- No --> Abort2["ABORT: Unrendered tags or schema discrepancies<br/>Fix vm.yaml before deploying"]
    Gate2 -- Yes --> Deploy["Proceed to Hypervisor Pre-Flight & Provisioning Pipeline"]
```

1. **Gate 1: Configuration Existence Check (SSOT)**:
   * Evaluates the VM operational specification (`inventory/{vmhost}/{vm}/vm.yaml`).
   * If missing, halts immediately and instructs the user to run `airlock_inventory`.
2. **Gate 2: Configuration & Runbook Validation Check**:
   * Validates YAML syntax and checks for unrendered template placeholders (`{{ VARIABLE }}`).
   * If supplementary runbook `VM.md` exists, validates it via [`verify_config.py`](../airlock_configure/scripts/verify_config.py).

---

## Deployment Pipeline Stages

Once the prerequisite gates pass, `deploy_vm.py` executes the automated pipeline:

1. **Structured Parameter Loading**:
   * Directly extracts domain name, hypervisor host, vCPUs, RAM, disk specs, static IP, MAC address, credentials, and proxy ports from `inventory/{vmhost}/{vm}/vm.yaml`.
2. **Workstation Access Preparation**:
   * Generates a dedicated ED25519 SSH keypair (`~/.ssh/airlock_vm_ed25519`) if not already present.
   * Configures `Host <vm_name>` in your local `~/.ssh/config` (including transparent `ProxyJump` for remote hypervisors).
3. **Libvirt Static DHCP Reservation**:
   * Registers a static DHCP host entry (`<host mac='...' name='...' ip='...'/>`) in libvirt's `default` virtual network (`virbr0`) idempotently.
4. **Base Image & Disk Overlay**:
   * Prefers a pre-baked golden Ubuntu 24.04 image (`airlock-golden-ubuntu-24.04.qcow2` with Docker, Node.js 22 LTS, Python, `uv`, and `qemu-guest-agent` pre-installed via `--bake-golden` / `--seed-golden`) for fast-boot cloning, falling back to downloading the standard Ubuntu 24.04 minimal cloud image.
   * Creates a fast copy-on-write `qcow2` overlay of the specified disk size.
5. **Cloud-Init NoCloud Seed Generation**:
   * Generates `meta-data` and `user-data` injecting primary user, secondary admin, authorized SSH keys, Docker runtime, and `qemu-guest-agent`.
   * Packages them into a NoCloud CD-ROM seed ISO using `cloud-localds`.
6. **Domain Provisioning (`virt-install`)**:
   * Launches the VM domain with UEFI bootloader, host-passthrough CPU mode, and VirtIO networking.
7. **Hypervisor Port Forwarder (`systemd-socket-proxyd`)**:
   * Configures and enables `/etc/systemd/system/{vm_name}-p{ext_port}-proxy.socket` (or user-level `~/.config/systemd/user/{vm_name}-p{ext_port}-proxy.socket` on zero-`sudo` rootless hypervisors) to route physical LAN traffic to the VM's internal application port with **zero processes running on your development workstation**.
8. **Pristine Snapshot Creation**:
   * Polls SSH connectivity until the VM is online and cloud-init has finished.
   * Creates a pristine baseline disk snapshot (`snapshot-base-clean`) for instant disaster rollback.
9. **Automated Inventory Synchronization**:
   * Automatically registers the newly provisioned VM in `inventory/{vmhost}/{vm}/vm.yaml` via `airlock_inventory`.
   * Refreshes the hypervisor host record in `inventory/{vmhost}/vmhost.yaml`.
   * On `--purge`, cleans up the VM directory in `inventory/{vmhost}/{vm}/` and refreshes host records.
10. **Proxy Connectivity Validation (`--validate-proxy`)**:
   * Requests `http://<hypervisor>:<proxy_port>/` once the guest application workload is started.
   * Confirms end-to-end communication through the multi-tier proxy pipeline.

---

## Usage

### 1. Dry-Run (Preview Plan Without Executing)

Simulates the entire deployment plan, displaying all generated commands and configurations:

```bash
python3 .agents/skills/airlock_deploy/scripts/deploy_vm.py --dry-run
```

### 2. Pre-Flight Verification Only

Verifies that prerequisite gates and hypervisor connectivity pass without provisioning:

```bash
python3 .agents/skills/airlock_deploy/scripts/deploy_vm.py --check-only
```

### 3. End-to-End Proxy Roundtrip Validation

Tests end-to-end communication by requesting the root URL via the hypervisor proxy:

```bash
python3 .agents/skills/airlock_deploy/scripts/deploy_vm.py --validate-proxy
```

### 4. Deploy the Virtual Machine

Executes the full automated provisioning pipeline:

```bash
# Interactive confirmation prompt:
python3 .agents/skills/airlock_deploy/scripts/deploy_vm.py

# Non-interactive / CI mode:
python3 .agents/skills/airlock_deploy/scripts/deploy_vm.py --yes
```

---

## VM Lifecycle & Power Management

`deploy_vm.py` also provides full day-2 lifecycle operations for the deployed VM:

```bash
# Check live domain status, snapshots, SSH reachability, and proxy status:
python3 .agents/skills/airlock_deploy/scripts/deploy_vm.py --status

# Power on the VM:
python3 .agents/skills/airlock_deploy/scripts/deploy_vm.py --start

# Graceful shutdown:
python3 .agents/skills/airlock_deploy/scripts/deploy_vm.py --stop

# Force terminate (if unresponsive):
python3 .agents/skills/airlock_deploy/scripts/deploy_vm.py --destroy

# Entirely remove the VM (destroy, undefine, remove NVRAM, disks, proxies, DHCP lease, and inventory record):
python3 .agents/skills/airlock_deploy/scripts/deploy_vm.py --purge
python3 .agents/skills/airlock_deploy/scripts/deploy_vm.py --purge --purge-ssh-keys

# Reboot:
python3 .agents/skills/airlock_deploy/scripts/deploy_vm.py --reboot

# Snapshot management (create, rollback, delete, flatten chain):
python3 .agents/skills/airlock_deploy/scripts/deploy_vm.py --snapshot before-upgrade
python3 .agents/skills/airlock_deploy/scripts/deploy_vm.py --rollback before-upgrade
python3 .agents/skills/airlock_deploy/scripts/deploy_vm.py --delete-snapshot before-upgrade
python3 .agents/skills/airlock_deploy/scripts/deploy_vm.py --flatten-snapshots --force

# Pre-bake a golden Ubuntu 24.04 cloud-init base image on a hypervisor:
python3 .agents/skills/airlock_deploy/scripts/deploy_vm.py --bake-golden --host remotehost

# Seed a new hypervisor with an already-established golden image from an existing vmhost:
python3 .agents/skills/airlock_deploy/scripts/deploy_vm.py --seed-golden --host remotehost
python3 .agents/skills/airlock_deploy/scripts/deploy_vm.py --seed-golden --host remotehost --source-host localhost
```

---

## AI Agent Integration

AI coding assistants can trigger deployment using the slash command:

```text
/airlock_deploy
```
