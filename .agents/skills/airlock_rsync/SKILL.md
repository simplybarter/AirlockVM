---
name: airlock_rsync
description: >-
  Evaluates project source code and dependencies to generate per-VM deploy_app_to_airlock.sh scripts in
  ~/.airlock/inventory/{vmhost}/{vm}/ and the multi-VM dispatcher (~/.airlock/bin/deploy_app_to_airlock.sh).
  Synchronizes ONLY the application files necessary to run and test workloads inside the dedicated AirlockVM
  virtual machine, excluding version control, documentation, agent configs, and local build artifacts.
---

# AirlockVM Rsync Generator Skill (`airlock_rsync`)

This skill evaluates your project directory to determine the exact tech stack (Python, Node.js, Go, Rust, Docker, static assets) and generates an optimized, executable [`deploy_app_to_airlock.sh`](../../../deploy_app_to_airlock.sh) in the project root.

The generated script ensures that **ONLY code needed to run the application on the VM is synchronized**, while excluding heavy local caches, local dependencies, virtual environments, documentation, and agent configurations.

---

## Directory Structure

```text
.agents/skills/airlock_rsync/
├── SKILL.md                          # Skill definition and instructions
└── scripts/
    └── generate_sync.py              # Project evaluation and script generator
```

---

## How It Works

1. **VM Target Discovery**:
   * Reads `~/.airlock/inventory/{vmhost}/{vm}/vm.yaml` (or `$AIRLOCK_INVENTORY_DIR`) to identify target VM domain names, `local_path` mappings, destination directories, `post_deploy` hooks, and per-repo `include`/`exclude` overrides.
2. **Intelligent Stack Evaluation**:
   * Analyzes project manifests (`requirements.txt`, `package.json`, `Cargo.toml`, `go.mod`, `Dockerfile`).
   * Determines files that must **never** be copied to the VM (such as `.git/`, `.agents/`, `.cursor/`, `.codeium/`, `.mcp.json`, local `node_modules/`, `venv/`, `.env*.local`, and documentation).
3. **Generates `deploy_app_to_airlock.sh`**:
   * Writes per-VM sync scripts to `~/.airlock/inventory/<vmhost>/<vm>/deploy_app_to_airlock.sh` and the multi-VM dispatcher to `~/.airlock/bin/deploy_app_to_airlock.sh` (plus repo root when run inside the AirlockVM checkout).

---

## Usage

### 1. Generate or Update `deploy_app_to_airlock.sh`

Run the generator from your repository:

```bash
python3 .agents/skills/airlock_rsync/scripts/generate_sync.py
```

To specify custom VM host or remote directory overrides:

```bash
python3 .agents/skills/airlock_rsync/scripts/generate_sync.py \
  --vm-host my-custom-vm \
  --remote-dir ~/my-app/
```

### 2. Using `deploy_app_to_airlock.sh` (Multi-VM Dispatcher & Deployment)

`~/.airlock/bin/deploy_app_to_airlock.sh` (and `./deploy_app_to_airlock.sh` in the AirlockVM repo) acts as a multi-VM dispatcher that forwards commands to each VM's dedicated deployment script (`~/.airlock/inventory/<vmhost>/<vm>/deploy_app_to_airlock.sh`). Flags may appear **before or after** `VM_NAME`.

```bash
# List all discovered inventory VMs and their deployment scripts:
~/.airlock/bin/deploy_app_to_airlock.sh --list

# Auto-resolve target VM from current working directory ($PWD matched against vm.yaml local_path):
# (Never falls back to an arbitrary default VM; reports contained VMs if run from a parent workspace)
~/.airlock/bin/deploy_app_to_airlock.sh

# Deploy to a specific VM (flags accepted in any order):
~/.airlock/bin/deploy_app_to_airlock.sh my-app-vm
~/.airlock/bin/deploy_app_to_airlock.sh --dry-run my-app-vm
~/.airlock/bin/deploy_app_to_airlock.sh my-app-vm --repo backend --no-restart

# Pass rsync options (--offline, --dry-run, --delete, --no-restart / --sync-only):
~/.airlock/bin/deploy_app_to_airlock.sh --offline
~/.airlock/bin/deploy_app_to_airlock.sh my-app-vm --delete

# Deploy application to all inventory VMs sequentially:
~/.airlock/bin/deploy_app_to_airlock.sh --all
```

### 3. Dynamic Post-Deploy Hooks (`post_deploy`)

In `~/.airlock/inventory/<vmhost>/<vm>/vm.yaml`, each repository entry can declare an optional `post_deploy:` command, `post_deploy_mode`, and per-repo `include`/`exclude` lists:

```yaml
repositories:
  - name: my-app
    local_path: /path/to/my-app
    remote_path: ~/my-app/
    post_deploy: "docker compose up -d --build"
    post_deploy_mode: foreground   # auto-inferred for docker compose up -d and systemctl restart/reload/start
    include:
      - "docs/templates/"
    exclude:
      - "data/raw/"
```

* When `post_deploy` is configured, `deploy_app_to_airlock.sh` automatically executes the command inside the repository's remote path on the VM after rsync finishes, using non-interactive SSH (`BatchMode=yes`, `ConnectTimeout=10`, keepalives).
* Use `--dry-run` to preview the planned post-deploy command without running it.
* Use `--no-restart` or `--sync-only` to sync code without triggering the post-deploy command.
* Repository `post_deploy_mode: foreground` runs a finite build/readiness hook synchronously, streams output into `app.log`, propagates a nonzero exit status, and does not kill a process by its listening port. When `post_deploy_mode` is omitted, finite detached hooks (`docker compose ... up -d/--detach`, `systemctl restart/reload/start`) automatically infer `foreground`; generic daemon commands default to `background`. Use `airlock_update_vm(post_deploy_mode="foreground", post_deploy="bash deploy/deploy.sh")` to persist the mode and regenerate scripts.
* Foreground hooks must terminate and own their readiness checks. The application-deploy MCP call (`airlock_deploy_app` in [`docs/MCP_SERVER.md`](../../../docs/MCP_SERVER.md)) permits up to 30 minutes for synchronization and hook completion; a hook failure prevents a success response.

You can also run any VM's deployment script directly:
```bash
~/.airlock/inventory/remotehost/my-app-vm/deploy_app_to_airlock.sh --offline
```

### Dry-Run Itemized Change Legend

When `--dry-run` is used, rsync itemizes each file transfer with an status prefix:
* `>f+++++++++`: New file to be copied to the VM
* `>f.st......`: Existing file whose size or timestamp has changed
* `*deleting  `: Remote file that will be removed (when `--delete` is enabled)
* `.d..t......`: Directory attributes updated

---

## Exclusion Invariants

The generator enforces strict exclusion rules:
* **Version Control**: `.git/`, `.github/`, `.gitignore`
* **Agent Frameworks**: `.agents/`, `.gemini/`, `.claude/`, `.cursor/`, `.codeium/`, `.mcp.json`
* **Local Runtimes & Caches**: `venv/`, `.venv/`, `node_modules/`, `__pycache__/`, `.pytest_cache/`, `dist/`, `.next/` *(these must be built natively inside the VM)*
* **Secrets & Local Configs**: `.env*.local`, `*.pem`, `*.key`, `my_*.json`
* **Documentation, Inventory & Runbooks**: `docs/`, `inventory/`, `analysis/`, `*.md`, `LICENSE`
