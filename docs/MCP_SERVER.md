# AirlockVM Model Context Protocol (MCP) Server

This document outlines the architecture, tooling specification, integration model, and security boundaries of the **AirlockVM MCP Server**.

---

## 1. Overview & Motivation

As development workflows scale across multiple applications (e.g., crawler fleets, autonomous agents, heavy machine learning pipelines), embedding virtualization tooling, scripts, and hypervisor secrets directly into individual project repositories leads to configuration drift, duplicate maintenance, and security vulnerabilities.

AirlockVM addresses this by acting as a **centralized, standalone Infrastructure Control Plane**. Through the **Model Context Protocol (MCP)**, AirlockVM exposes high-level infrastructure tools to AI coding agents (such as Antigravity, Claude Code, Cursor, and custom agent harnesses) without requiring client project repositories to carry hypervisor logic, SSH keys, or virtualization configs.

```mermaid
flowchart TD
    subgraph ClientProjects["Client Workspaces (Pure Application Code)"]
        A["AppSurfer"]
        B["NoHumanRequired"]
        C["Other Repositories..."]
    end

    subgraph AgentEnvironment["AI Agent / IDE Environment"]
        IDE["AI Assistant / IDE Agent<br/>(Antigravity / Cursor / Claude)"]
        Config["mcp_config.json"]
    end

    subgraph AirlockVMControlPlane["AirlockVM Control Plane (Standalone)"]
        MCP["AirlockVM MCP Server<br/>(airlock-mcp stdio / Python 3.11+)"]
        SSOT["Inventory SSOT<br/>(~/.airlock/inventory/{vmhost}/{vm}/vm.yaml)"]
        Core["Core Engine<br/>(deploy_vm.py / deploy_app_to_airlock.sh)"]
    end

    subgraph Hypervisors["Physical / Local Hypervisors"]
        Hyp["Hypervisor (e.g. remotehost)<br/>KVM / QEMU / libvirt"]
        VM1["appsurfer-vm<br/>Isolated Workload :3000"]
        VM2["nohuman-vm<br/>Isolated Workload :3000"]
        Proxy["systemd-socket-proxyd<br/>Forwarders (:3001, :3002)"]
    end

    ClientProjects -.->|Zero VM artifacts| IDE
    IDE -->|Reads MCP config| Config
    Config -->|Spawns stdio process| MCP
    MCP --> SSOT
    MCP --> Core
    Core -->|libvirt / SSH / rsync| Hyp
    Hyp --> VM1
    Hyp --> VM2
    Hyp --> Proxy
```

---

## 2. Runtime & Packaging

The AirlockVM MCP Server runs in an isolated Python virtual environment configured via modern PEP 621 packaging:

* **Python Runtime**: Python 3.11+ (`>=3.11`)
* **Packaging Specification**: [pyproject.toml](../pyproject.toml) managed with `hatchling`
* **MCP SDK**: `mcp>=2.3.0` (`mcp.server.mcpserver.MCPServer`)
* **Transport**: Standard I/O (`stdio`), enabling zero-network local agent execution with immediate lifecycle termination when the agent disconnects.
* **Console Entry Point**: `airlock-mcp` (points to `airlock.mcp.server:main`)
* **Standard Installation**: Run `./install_airlock_mcp.sh` to install `airlock-mcp` into `~/.local/bin/` via `uv tool` or `pipx`.

---

## 3. Tool Specification

The MCP server exposes standard, declarative tools enabling agents to inspect, deploy, sync, and manage execution virtual machines:

### 3.1. Inspection & Observability

| Tool Name | Parameters | Description |
| :--- | :--- | :--- |
| `airlock_list` | `live_probe: bool = False` | Discovers and lists all registered hypervisors and VMs across active inventory search paths (`~/.airlock/inventory/` or `$AIRLOCK_INVENTORY_DIR`), including their allocated IPs, mapped repositories, and external forwarding ports. When `live_probe=True`, queries libvirt once per unique host to attach real-time `live_state` (`running`, `shut off`, `not provisioned`, or `unreachable`) and `aligned` flags. |
| `airlock_list_hypervisors` | `live_probe: bool = False` | Enumerates all registered hypervisors from `vmhost.yaml` along with CPU cores, RAM headroom, storage pools, networks, `connection.ssh_key_path`, rootless capability, and VM counts; optionally probes live RAM and CPU load. |
| `airlock_status` | `vm_name: str` | Queries the target VM's live status (`running`, `shut off`, etc.), current IP lease, uptime, and available disk snapshots. |
| `airlock_detect_app` | `local_path: str` | Intelligently inspects project manifests (`package.json`, `pyproject.toml`, `Cargo.toml`, `go.mod`, `compose.yaml`) to infer framework, internal port, and `post_deploy` command. |
| `airlock_health_check` | `vm_name: str`<br/>`app_name: str = ""` <br/>`path: str = "/"` | Probes the live hypervisor route with retries. If failing or crashing, automatically connects to the VM over SSH and captures runtime logs for instant diagnosis. |
| `airlock_diagnose` | `vm_name: str`<br/>`app_name: str = ""` | Multi-layer crash diagnostic engine: inspects guest journal logs, internal port listeners, hypervisor proxy sockets, and detects root causes with actionable remediation. |
| `airlock_audit_drift` | `vm_name: str` | Audits live hypervisor domain and systemd proxy state against inventory SSOT, detecting discrepancies in vCPU, RAM, MAC address, and state. |
| `airlock_reconcile` | `vm_name: str`<br/>`strategy: str = "refresh_inventory"` | Reconciles detected drift between inventory SSOT and live hypervisor. |
| `airlock_profile_workload` | `vm_name: str`<br/>`duration_sec: int = 2` | Measures real-time CPU, RAM, swap, and process load inside a running VM and computes rightsizing guidance to reclaim hypervisor resources. |
| `airlock_audit_security` | `vm_name: str`<br/>`app_name: str = ""` | Audits isolation boundaries: verifies zero secret/key leaks on guest VM, checks AppArmor confinement, and confirms zero workload processes on workstation. |
| `airlock_ping` | *(none)* | Health check verifying that the MCP server and Python runtime are responsive. |

### 3.2. Sizing, Placement & Network Automation

| Tool Name | Parameters | Description |
| :--- | :--- | :--- |
| `airlock_find_port` | `vm_name: str = ""` <br/>`internal_port: int = 3000`<br/>`preferred_port: int = 0`<br/>`vmhost: str = ""` | Audits both inventory reservations and live hypervisor TCP listening sockets over SSH to discover and return the next clean, conflict-free external proxy port. Auto-selects hypervisor if omitted. |
| `airlock_alloc_network` | `vmhost: str = ""` <br/>`network_name: str = "default"` | Audits libvirt network definitions and reservations, allocating the next available static IP and generating a collision-free MAC address (`52:54:00:xx:xx:xx`). Auto-detects hypervisor if omitted. |
| `airlock_select_host` | `required_vcpu: int = 2`<br/>`required_ram_mib: int = 2048`<br/>`required_disk_gb: int = 20` | Audits CPU, available RAM headroom, and running VMs across registered hypervisors to select the optimal host for placement. |

### 3.3. Lifecycle, Safety & Power Management

| Tool Name | Parameters | Description |
| :--- | :--- | :--- |
| `airlock_power` | `vm_name: str`<br/>`action: "start" \| "stop" \| "reboot" \| "destroy"` | Issues power state transitions via libvirt (`virsh start`, `virsh shutdown`, `virsh reboot`, `virsh destroy`). |
| `airlock_purge_vm` | `vm_name: str`<br/>`dry_run: bool = False`<br/>`purge_ssh_keys: bool = False` | Permanently removes a VM domain, NVRAM, disk/snapshot images, libvirt static DHCP reservation, proxy sockets, `~/.ssh/config` host block, and inventory record (regenerating the sync dispatcher). |
| `airlock_checkpoint` | `vm_name: str`<br/>`action: "create" \| "revert"`<br/>`snapshot_name: str = ""` | Creates automated pre-deployment disk snapshot checkpoints or reverts back to a clean state if experimental workloads crash. |
| `airlock_snapshot` | `vm_name: str`<br/>`action: "create" \| "revert" \| "list" \| "delete" \| "flatten"`<br/>`snapshot_name: str = ""`<br/>`force: bool = False`<br/>`dry_run: bool = False` | Manages external disk-only snapshots (`create`, `revert`, `list`, safe `delete`, and `flatten` to consolidate the entire `qcow2` backing chain into the VM base disk, prune old overlays/metadata, optionally create a fresh baseline snapshot, and sync `vm.yaml`). |

### 3.4. Provisioning & Workload Deployment

| Tool Name | Parameters | Description |
| :--- | :--- | :--- |
| `airlock_create_vm` | `local_path: str`<br/>`vmhost: str = ""` <br/>`vm_name: str = ""` <br/>`app_name: str = ""` <br/>`internal_port: int = 0`<br/>`external_port: int = 0`<br/>`post_deploy: str = ""` <br/>`vcpu: int = 2`<br/>`memory_mib: int = 2048`<br/>`disk_gib: int = 20` | Generates a new dedicated execution virtual machine specification and runbook in `inventory/{vmhost}/{vm}/` for an application. Auto-detects stack/ports/commands, selects optimal hypervisor, caps vCPU safely below host capacity, allocates static IP/MAC and conflict-free proxy ports, and regenerates sync scripts. |
| `airlock_update_vm` | `vm_name: str`<br/>`vcpu: int = 0`<br/>`memory_mib: int = 0`<br/>`disk_size_gib: int = 0`<br/>`internal_port: int = 0`<br/>`external_port: int = 0`<br/>`post_deploy: str \| None = None`<br/>`post_deploy_mode: str \| None = None`<br/>`include: list[str] \| None = None`<br/>`exclude: list[str] \| None = None`<br/>`app_name: str = ""` | Updates an existing VM's resources, ports, `post_deploy` command and execution mode (`foreground` or `background`), or per-repo rsync `include`/`exclude` rules in `vm.yaml`, automatically updating `proxy_socket_service`, re-rendering `VM.md`, and regenerating sync scripts. |
| `airlock_attach_app` | `vm_name: str`<br/>`local_path: str`<br/>`app_name: str = ""` <br/>`internal_port: int = 0`<br/>`external_port: int = 0`<br/>`post_deploy: str = ""` | Registers or updates an application repository in an existing `inventory/{vmhost}/{vm}/vm.yaml`. Auto-detects stack/ports/commands if omitted, and auto-allocates conflict-free host ports. |
| `airlock_preflight` | `vm_name: str` | Non-destructive pre-flight deployability confirmation: live probe of SSH access (rootless `libvirt`/`kvm` or `sudo`), `/dev/kvm`, `libvirtd`, IP silence, port conflicts, disk headroom, base/golden image availability, and host RAM safety. Returns verdict (`READY_TO_DEPLOY` / `BLOCKED`) with confidence score. |
| `airlock_deploy_vm` | `vm_name: str`<br/>`dry_run: bool = False` | Enforces pre-flight capability checks and provisions/updates the VM domain: SSH key generation, static DHCP reservations on `virbr0`, cloud-init NoCloud ISO seeding, `virt-install`, and hypervisor `systemd-socket-proxyd` forwarders (system or rootless user units) for all mapped repository ports. |
| `airlock_deploy_app` | `vm_name: str`<br/>`app_name: str = ""` <br/>`dry_run: bool = False`<br/>`delete: bool = False`<br/>`no_restart: bool = False`<br/>`offline: bool = False`<br/>`checkpoint: bool = False`<br/>`verify_health: bool = False` | Synchronizes application source code to the target VM using `deploy_app_to_airlock.sh`. Supports `--delete` mirror sync, optional safety snapshot checkpoints, and post-deploy HTTP route health verification. |
| `airlock_exec` | `vm_name: str`<br/>`command: str`<br/>`workdir: str = ""` <br/>`timeout: int = 120` | Executes build, test, or diagnostic shell commands inside the isolated guest VM over SSH using base64-safe transport and bounded timeouts. |
| `airlock_bake_image` | `vmhost: str = "localhost"`<br/>`force: bool = False`<br/>`dry_run: bool = False` | Pre-bakes a golden Ubuntu 24.04 `qcow2` base image (`airlock-golden-ubuntu-24.04.qcow2`, with Docker, Node.js 22 LTS, Python, `uv`, and QEMU Guest Agent pre-installed) using `LIBGUESTFS_BACKEND=direct` and automatic SLIRP network bootstrap so new VMs still boot with cloud-init while skipping package downloads. On rootless hosts, requires readable `/boot/vmlinuz-*` (`0644`). |
| `airlock_seed_image` | `target_host: str`<br/>`source_host: str = ""`<br/>`force: bool = False`<br/>`dry_run: bool = False` | Seeds a target hypervisor with an already-established `airlock-golden-ubuntu-24.04.qcow2` golden image streamed from an existing registered `vmhost` (auto-discovered if `source_host` is omitted), with SHA-256 checksum verification and atomic publish. Eliminates re-baking and `virt-customize` requirements on additional hypervisors. |
| `airlock_add_vmhost` | `host: str`<br/>`user: str = ""`<br/>`port: int = 22`<br/>`key: str = ""`<br/>`seed_image: bool = False`<br/>`seed_from: str = ""`<br/>`force_seed: bool = False`<br/>`dry_run: bool = False` | Discovers and registers a hypervisor host in `inventory/{host}/vmhost.yaml`. When `seed_image=True` (or `seed_from` is specified), subsequently streams the established golden base image from an existing registered `vmhost` to the new hypervisor. |

---

## 4. Connecting Client Projects to the MCP Server

Client projects connect to AirlockVM by registering the MCP server in their agent configuration.

### 4.1. Configuration (`mcp_config.json`)

To enable AirlockVM tools in any project or globally in Antigravity / Claude Code / Cursor:

```json
{
  "mcpServers": {
    "airlock": {
      "command": "/path/to/AirlockVM/.venv/bin/airlock-mcp"
    }
  }
}
```

Or using direct Python execution:

```json
{
  "mcpServers": {
    "airlock": {
      "command": "/path/to/AirlockVM/.venv/bin/python",
      "args": ["-m", "airlock.mcp.server"]
    }
  }
}
```

### 4.2. Automated Client Onboarding (`connect_airlock.sh`)

AirlockVM provides a helper script (`connect_airlock.sh`) to automatically register or remove the AirlockVM MCP Server across all major IDEs and AI agent harnesses without manual JSON editing:

* **Supported Platforms & Scopes**: each platform is written only where it actually reads MCP configuration (`--target <dir>` = project scope, `--global` = user scope under `$HOME`):

| Flag | Global (`--global`) | Project (`--target`) | Root key |
| :--- | :--- | :--- | :--- |
| `--antigravity` | `~/.gemini/config/mcp_config.json` | `.agents/plugins/airlock/{plugin.json,mcp_config.json}` | `mcpServers` |
| `--gemini` | `~/.gemini/settings.json` | `.gemini/settings.json` | `mcpServers` |
| `--vscode` | `~/.config/Code/User/mcp.json` | `.vscode/mcp.json` | `servers` (entry includes `"type": "stdio"`) |
| `--cursor` | `~/.cursor/mcp.json` | `.cursor/mcp.json` | `mcpServers` |
| `--claude` | `~/.claude.json` (user scope), Claude Desktop config | `.mcp.json` | `mcpServers` |
| `--windsurf` | `~/.codeium/windsurf/mcp_config.json` | *(none; Windsurf has no project-level config)* | `mcpServers` |
| `--jetbrains` | `~/.junie/mcp/mcp.json` (Junie) | `.junie/mcp/mcp.json` | `mcpServers` |
| `--universal` | *(none)* | `.mcp.json` | `mcpServers` |

* **Platform selection**: with no platform flags (or `--detected`), only platforms found on the machine are configured (CLI on `PATH` or a standard install location; leftover config directories alone do not count, and the generic `.mcp.json` is never auto-selected). `--all` configures every supported platform regardless of detection. An explicit flag such as `--cursor` is always honored, but prints a warning if the platform is not detected. `--remove` and `--list` default to every platform. Run `./connect_airlock.sh --detect` to print each platform's detection status and evidence (read-only).
* **Portable configs**: by default the entry holds this machine's absolute `airlock-mcp` path (works for GUI IDEs that do not inherit your shell `PATH`). Add `--portable` to write the bare command `airlock-mcp` instead, which is safe to commit to a shared project but requires `airlock-mcp` on `PATH` wherever the project is opened.
* **Safety**: updates are additive. Existing servers are preserved, a `<file>.airlock.bak` backup is written before modifying an existing file, and files that cannot be parsed as JSON (e.g. JSONC with comments) are skipped with an error instead of being overwritten. Explicitly requested platforms with no config location in the selected scope are reported and skipped.

```bash
# Connect the current client project workspace (with interactive confirmation):
./connect_airlock.sh

# Connect all detected IDEs in a specific project workspace:
./connect_airlock.sh --target /path/to/AppSurfer --all

# Connect specific IDEs (e.g. VS Code & Antigravity):
./connect_airlock.sh --target /path/to/AppSurfer --vscode --antigravity

# Auto-approve without interactive prompt (useful in CI / automation):
./connect_airlock.sh --target /path/to/AppSurfer --yes

# Connect globally for the current user across all installed IDEs:
./connect_airlock.sh --global --all

# Inspect active AirlockVM registrations:
./connect_airlock.sh --list
```

* **Without the repository**: the installed `airlock` CLI bundles the connector. `airlock mcp-connect-app [ARGS...]` forwards all arguments unchanged to it and runs in your current directory, so the default target is the project you are in:

```bash
cd /path/to/my-app
airlock mcp-connect-app                 # detected platforms, current directory
airlock mcp-connect-app --detect        # show detected platforms
airlock mcp-connect-app --target ../other-app --vscode --portable
airlock mcp-connect-app --help          # full connector help
```

---

## 5. Security Model & Isolation Boundaries

AirlockVM enforces strict security boundaries between the developer workstation, client codebases, and physical hypervisors:

1. **Clean Client Repositories**: Client application repositories contain zero hypervisor scripts, zero libvirt configurations, and zero SSH keys. Their `.gitignore` files remain standard and minimal.
2. **Private Inventory**: Hypervisor details, SSH access definitions, and guest configuration templates in `~/.airlock/inventory/` (or configured via `$AIRLOCK_INVENTORY_DIR`) are strictly local and decoupled from version control.
3. **Dedicated Port Proxying**: Workloads listening on internal guest ports (e.g. `3000`) are mapped on the hypervisor host via isolated `systemd-socket-proxyd` instances (`{vm_name}-p{ext_port}-proxy.socket`). The local workstation does not run background SSH tunnels or expose local ports.
4. **Principle of Least Privilege**: AI agents interacting with client applications only receive high-level MCP tool invocations (`airlock_deploy_app`, `airlock_status`). The agent does not need root credentials or raw SSH execution on hypervisor nodes.

---

## 6. Integration Testing & Permutation Coverage

Every tool and sub-engine exposed by the AirlockVM MCP Server is verified through an automated 40-permutation test suite (`tests/test_integration_permutations.py`) and deterministic unit tests (`tests/test_unit_mitigations.py`):

```bash
# Execute full MCP server permutation suite:
.venv/bin/python -m unittest tests/test_integration_permutations.py -v
```

See [Integration Testing Guide](INTEGRATION_TESTING.md) for full details on test fixtures, topologies, and verification criteria.

### Deployment completion semantics

Set a repository's `post_deploy_mode` to `foreground` for finite build/start/readiness hooks. The generated script waits, streams output to `app.log`, and returns the hook's failure status without terminating a port owner. Mode is stored in inventory and survives regeneration; it can be set through `airlock_update_vm` or `airlock update --post-deploy-mode foreground`. Unspecified mode retains background daemon launching and does not claim readiness. `airlock_deploy_app` allows up to 1,800 seconds; the finite hook must enforce its own bounded build and readiness deadlines. With `verify_health=True`, an unhealthy reachability result changes the overall deployment result to failure. Application-specific readiness/content checks belong in the finite hook.
