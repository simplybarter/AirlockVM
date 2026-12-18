"""AirlockVM Unified CLI Tool.

Provides unified command-line entrypoints for managing isolated execution
virtual machines, synchronizing code, and inspecting hypervisors.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import sys

from airlock.mcp.server import (
    airlock_add_vmhost,
    airlock_audit_drift,
    airlock_audit_security,
    airlock_bake_image,
    airlock_diagnose,
    airlock_exec,
    airlock_list,
    airlock_list_hypervisors,
    airlock_ping,
    airlock_preflight,
    airlock_purge_vm,
    airlock_seed_image,
    airlock_snapshot,
    airlock_status,
    airlock_update_vm,
)
from airlock.transport import get_python_bin, resolve_asset_path, resolve_sync_dispatcher, validate_identifier

AIRLOCK_ROOT = Path(__file__).resolve().parents[2]
PYTHON_BIN = get_python_bin(AIRLOCK_ROOT)

DEPLOY_SCRIPT = resolve_asset_path(".agents/skills/airlock_deploy/scripts/deploy_vm.py", AIRLOCK_ROOT)
CONFIGURE_SCRIPT = resolve_asset_path(".agents/skills/airlock_configure/scripts/configure_vm.py", AIRLOCK_ROOT)
SYNC_DISPATCHER = resolve_sync_dispatcher(AIRLOCK_ROOT)
CONNECT_SCRIPT = resolve_asset_path("connect_airlock.sh", AIRLOCK_ROOT)


def cmd_ping(args: argparse.Namespace) -> int:
    print(airlock_ping())
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    live = bool(getattr(args, "live", False))
    res = airlock_list(live_probe=live)
    vms = res.get("vms", [])
    if not vms:
        print("No virtual machines currently documented in inventory.")
        return 0

    print(f"\nAirlockVM Inventory ({len(vms)} VMs registered):")
    if live:
        print(
            f"{'VM NAME':<28} {'HOST':<16} {'RECORDED':<16} {'LIVE STATE':<16} "
            f"{'ALIGNED':<8} {'IP':<16} {'PORTS':<11}"
        )
        print("-" * 116)
        for v in vms:
            aligned_str = "ok" if v.get("aligned") else "DRIFT"
            ports = f"{v['external_port']}->{v['internal_port']}"
            print(
                f"{v['vm_name']:<28} {v['host']:<16} {v['state']:<16} {v.get('live_state', 'unknown'):<16} "
                f"{aligned_str:<8} {v['ip']:<16} {ports:<11}"
            )
    else:
        print(f"{'VM NAME':<28} {'HOST':<16} {'STATE':<16} {'IP':<16} {'EXT PORT':<10} {'INT PORT':<10}")
        print("-" * 100)
        for v in vms:
            print(
                f"{v['vm_name']:<28} {v['host']:<16} {v['state']:<16} {v['ip']:<16} "
                f"{v['external_port']:<10} {v['internal_port']:<10}"
            )
    print()
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    res = airlock_status(args.vm_name)
    if not res.get("success"):
        print(f"Error querying status for '{args.vm_name}': {res.get('error', 'unknown error')}", file=sys.stderr)
        return 1
    print(res.get("stdout", ""))
    return 0


def cmd_probe(args: argparse.Namespace) -> int:
    cmd = [str(PYTHON_BIN), str(CONFIGURE_SCRIPT), "--probe", args.host]
    if args.interactive:
        cmd.append("--interactive")
    if args.dry_run:
        cmd.append("--dry-run")
    proc = subprocess.run(cmd, cwd=AIRLOCK_ROOT)
    return proc.returncode


def cmd_deploy(args: argparse.Namespace) -> int:
    cmd = [str(PYTHON_BIN), str(DEPLOY_SCRIPT)]
    if args.vm:
        cmd.extend(["--vm", args.vm])
    if args.dry_run:
        cmd.append("--dry-run")
    if args.yes:
        cmd.append("--yes")
    proc = subprocess.run(cmd, cwd=AIRLOCK_ROOT)
    return proc.returncode


def cmd_sync(args: argparse.Namespace) -> int:
    dispatcher = resolve_sync_dispatcher(AIRLOCK_ROOT)
    if not dispatcher.exists():
        print(f"Sync dispatcher script '{dispatcher}' not found. Run generate_sync.py first.", file=sys.stderr)
        return 1

    cmd = [str(dispatcher)]
    if args.vm:
        cmd.append(args.vm)
    if args.dry_run:
        cmd.append("--dry-run")
    if args.delete:
        cmd.append("--delete")
    proc = subprocess.run(cmd, cwd=AIRLOCK_ROOT)
    return proc.returncode


MCP_CONNECT_APP_CMD = "mcp-connect-app"


def cmd_mcp_connect_app(connector_args: list[str]) -> int:
    """Registers the airlock MCP server in a project's IDE/agent configs via the bundled connector.

    All arguments are forwarded unchanged to connect_airlock.sh and it runs in the caller's working
    directory, so the default target is the current project.
    """
    script = Path(CONNECT_SCRIPT)
    if not script.is_file():
        print(f"Error: bundled MCP connector not found at {script}. Reinstall with ./install_airlock_mcp.sh.", file=sys.stderr)
        return 1
    try:
        proc = subprocess.run(["bash", str(script), *connector_args])
    except FileNotFoundError:
        print("Error: 'bash' is required to run the MCP connector.", file=sys.stderr)
        return 1
    return proc.returncode


def cmd_connect(args: argparse.Namespace) -> int:
    if not args.vm:
        print("Error: Target VM domain name is required (e.g. 'airlock connect <vm_name>').", file=sys.stderr)
        return 1

    try:
        safe_vm = validate_identifier(args.vm, "VM name")
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.ide == "vscode":
        cmd = ["code", "--remote", f"ssh-remote+{safe_vm}"]
    elif args.ide == "cursor":
        cmd = ["cursor", "--remote", f"ssh-remote+{safe_vm}"]
    else:
        cmd = ["ssh", safe_vm]

    try:
        proc = subprocess.run(cmd)
        return proc.returncode
    except FileNotFoundError:
        print(f"Error: Required executable '{cmd[0]}' not found in PATH.", file=sys.stderr)
        return 1


def cmd_preflight(args: argparse.Namespace) -> int:
    res = airlock_preflight(args.vm_name)
    deployable = bool(res.get("deployable"))
    verdict = res.get("verdict") or ("READY_TO_DEPLOY" if deployable else "BLOCKED")
    print(f"\nAirlockVM Pre-Flight Audit: {args.vm_name} on {res.get('host', 'unknown')}")
    print(f"Overall Status: {verdict}")
    print(f"Checks: {res.get('passed_checks', 0)}/{res.get('total_checks', 0)} passed\n")
    for name, c in res.get("checks", {}).items():
        status = c.get("status", "UNKNOWN")
        msg = c.get("message", "")
        symbol = "✓" if status == "PASS" else ("⚠" if status in ("WARN", "SKIPPED") else "✗")
        print(f"  {symbol} [{status}] {name:<22}: {msg}")
    if res.get("remediations"):
        print("\nActionable Remediations:")
        for rem in res.get("remediations", []):
            print(f"  - {rem}")
    print()
    return 0 if deployable else 1


def cmd_diagnose(args: argparse.Namespace) -> int:
    res = airlock_diagnose(args.vm_name, app_name=args.app_name or "")
    print(f"\nAirlockVM Diagnostics: {args.vm_name}")
    print(f"Root Cause: {res.get('root_cause')}")
    print(f"Suggested Action: {res.get('suggested_action')}\n")
    print("Findings:")
    for f in res.get("findings", []):
        print(f"  - {f}")
    print()
    return 0


def cmd_drift(args: argparse.Namespace) -> int:
    res = airlock_audit_drift(args.vm_name)
    if not res.get("success"):
        print(f"Error auditing drift for '{args.vm_name}': {res.get('error', 'unknown error')}", file=sys.stderr)
        return 1
    has_drift = bool(res.get("has_drift"))
    print(f"\nAirlockVM Drift Audit: {args.vm_name}")
    print(f"Drift Detected: {'YES' if has_drift else 'NO'}")
    items = res.get("drift_items", [])
    if items:
        for item in items:
            attr = item.get("attribute", item.get("field", "unknown"))
            expected = item.get("inventory_value", item.get("expected", ""))
            live = item.get("live_value", item.get("live", ""))
            print(f"  - [{attr}]: Expected '{expected}' vs Live '{live}'")
    else:
        print("  Domain and hypervisor proxy state match inventory SSOT.")
    print()
    return 0


def cmd_snapshot(args: argparse.Namespace) -> int:
    action = "revert" if args.action == "rollback" else args.action
    kwargs: dict = {
        "action": action,
        "snapshot_name": args.snapshot_name or "",
    }
    if getattr(args, "force", False):
        kwargs["force"] = True
    if getattr(args, "dry_run", False):
        kwargs["dry_run"] = True
    res = airlock_snapshot(args.vm_name, **kwargs)
    if not res.get("success"):
        print(f"Error executing snapshot '{action}' on '{args.vm_name}': {res.get('error') or res.get('stderr', 'unknown error')}", file=sys.stderr)
        return 1
    if res.get("stdout"):
        print(res["stdout"])
    return 0


def cmd_audit_security(args: argparse.Namespace) -> int:
    res = airlock_audit_security(args.vm_name, app_name=args.app_name or "")
    if not res.get("success"):
        print(f"Error auditing security for '{args.vm_name}': {res.get('error', 'unknown error')}", file=sys.stderr)
        return 1
    print(f"\nAirlockVM Security Audit: {args.vm_name} on {res.get('host', 'unknown')}")
    print(f"Verdict: {res.get('verdict', 'UNKNOWN')} (Violations: {res.get('violations_count', 0)})\n")
    for item in res.get("findings", []):
        status = item.get("status", "UNKNOWN")
        symbol = "✓" if status == "PASS" else ("⚠" if status in ("WARN", "INFO") else "✗")
        print(f"  {symbol} [{status}] {item.get('check', 'check'):<26}: {item.get('detail', '')}")
    print()
    return 0 if res.get("compliant") else 1


def cmd_exec(args: argparse.Namespace) -> int:
    raw_cmd = args.cmd
    if raw_cmd and raw_cmd[0] == "--":
        raw_cmd = raw_cmd[1:]
    command_str = " ".join(raw_cmd).strip()
    if not command_str:
        print("Error: Command is required (e.g. 'airlock exec <vm_name> -- pytest').", file=sys.stderr)
        return 1
    res = airlock_exec(
        vm_name=args.vm_name,
        command=command_str,
        workdir=args.workdir or "",
        timeout=args.timeout,
    )
    if res.get("error"):
        print(f"Error: {res['error']}", file=sys.stderr)
        return 1
    if res.get("stdout"):
        print(res["stdout"])
    if res.get("stderr"):
        print(res["stderr"], file=sys.stderr)
    return int(res.get("returncode", 1))


def cmd_bake_image(args: argparse.Namespace) -> int:
    res = airlock_bake_image(vmhost=args.host, force=args.force, dry_run=args.dry_run)
    if res.get("stdout"):
        print(res["stdout"])
    if res.get("stderr"):
        print(res["stderr"], file=sys.stderr)
    return 0 if res.get("success") else 1


def cmd_seed_image(args: argparse.Namespace) -> int:
    res = airlock_seed_image(
        target_host=args.host,
        source_host=args.source_host or "",
        force=args.force,
        dry_run=args.dry_run,
    )
    if res.get("stdout"):
        print(res["stdout"])
    if res.get("stderr"):
        print(res["stderr"], file=sys.stderr)
    if not res.get("success") and res.get("error"):
        print(f"Error: {res['error']}", file=sys.stderr)
    return 0 if res.get("success") else 1


def cmd_add_host(args: argparse.Namespace) -> int:
    res = airlock_add_vmhost(
        host=args.host,
        user=args.user or "",
        port=args.port,
        key=args.key or "",
        seed_image=args.seed_image,
        seed_from=args.seed_from or "",
        force_seed=args.force_seed,
        dry_run=args.dry_run,
    )
    inv = res.get("inventory") or {}
    if inv.get("stdout"):
        print(inv["stdout"])
    if inv.get("stderr"):
        print(inv["stderr"], file=sys.stderr)
    seed = res.get("image_seed")
    if seed:
        if seed.get("stdout"):
            print(seed["stdout"])
        if seed.get("stderr"):
            print(seed["stderr"], file=sys.stderr)
    if not res.get("success") and res.get("error"):
        print(f"Error: {res['error']}", file=sys.stderr)
    return 0 if res.get("success") else 1


def cmd_hosts(args: argparse.Namespace) -> int:
    res = airlock_list_hypervisors(live_probe=args.live)
    hosts = res.get("hypervisors", [])
    if not hosts:
        print("No hypervisors currently documented in inventory.")
        return 0

    print(f"\nAirlockVM Hypervisors ({len(hosts)} registered):")
    if args.live:
        print(f"{'HOST':<16} {'CONN':<6} {'CORES':<6} {'RAM (AVAIL/TOT)':<18} {'DISK AVAIL':<11} {'VMS':<7} {'LOAD':<6} {'OS'}")
        print("-" * 96)
    else:
        print(f"{'HOST':<16} {'CONN':<6} {'CORES':<6} {'RAM (AVAIL/TOT)':<18} {'DISK AVAIL':<11} {'VMS':<7} {'OS'}")
        print("-" * 88)

    for h in hosts:
        ram_str = f"{h['available_ram_mib']}/{h['total_ram_mib']} MiB"
        disk_str = f"{h['available_disk_gb']} GB"
        vms_str = f"{h['running_vms']}/{h['vm_count']}"
        if args.live:
            load_str = f"{h['load_average_1m']:.2f}" if h.get("load_average_1m") is not None else "-"
            print(f"{h['host']:<16} {h['connection_type']:<6} {h['total_cores']:<6} {ram_str:<18} {disk_str:<11} {vms_str:<7} {load_str:<6} {h['os']}")
        else:
            print(f"{h['host']:<16} {h['connection_type']:<6} {h['total_cores']:<6} {ram_str:<18} {disk_str:<11} {vms_str:<7} {h['os']}")
    print()
    return 0


def cmd_update(args: argparse.Namespace) -> int:
    res = airlock_update_vm(
        vm_name=args.vm_name,
        vcpu=args.vcpu or 0,
        memory_mib=args.memory_mib or 0,
        disk_size_gib=args.disk_gib or 0,
        internal_port=args.internal_port or 0,
        external_port=args.external_port or 0,
        post_deploy=args.post_deploy,
        post_deploy_mode=args.post_deploy_mode,
        app_name=args.app_name or "",
    )
    if not res.get("success"):
        print(f"Error updating VM '{args.vm_name}': {res.get('error', 'unknown error')}", file=sys.stderr)
        return 1
    print(res.get("message", "VM updated."))
    for field, diff in (res.get("changes") or {}).items():
        print(f"  - {field}: {diff.get('old')} -> {diff.get('new')}")
    for w in res.get("warnings") or []:
        print(f"  [!] {w}")
    return 0


def cmd_purge(args: argparse.Namespace) -> int:
    if not args.dry_run and not args.yes:
        confirm = input(
            f"Permanently purge VM '{args.vm_name}' (domain, disks, snapshots, DHCP reservation, proxies, SSH config)? [y/N]: "
        ).strip().lower()
        if confirm not in ("y", "yes"):
            print("Purge cancelled.")
            return 0
    res = airlock_purge_vm(
        vm_name=args.vm_name,
        dry_run=args.dry_run,
        purge_ssh_keys=args.purge_ssh_keys,
    )
    if res.get("stdout"):
        print(res["stdout"])
    if res.get("stderr"):
        print(res["stderr"], file=sys.stderr)
    if not res.get("success") and res.get("error"):
        print(f"Error: {res['error']}", file=sys.stderr)
    return 0 if res.get("success") else 1


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    # Forward everything after mcp-connect-app verbatim (including -h/--help) to the connector script.
    if raw_argv and raw_argv[0] == MCP_CONNECT_APP_CMD:
        return cmd_mcp_connect_app(raw_argv[1:])

    parser = argparse.ArgumentParser(
        prog="airlock",
        description="AirlockVM: Dedicated Execution Virtual Machine Control Plane & Isolation Platform",
    )
    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    # ping
    subparsers.add_parser("ping", help="Ping the AirlockVM runtime")

    # list
    p_list = subparsers.add_parser("list", help="List virtual machines in inventory")
    p_list.add_argument(
        "--live",
        action="store_true",
        help="Probe hypervisors via libvirt for live VM state (running, shut off, not provisioned)",
    )

    # status
    p_status = subparsers.add_parser("status", help="Query live VM status")
    p_status.add_argument("vm_name", help="Domain name of target VM")

    # probe
    p_probe = subparsers.add_parser("probe", help="Probe hypervisor and generate runbook")
    p_probe.add_argument("host", help="Hypervisor host ('localhost', or remote host name)")
    p_probe.add_argument("--interactive", action="store_true", help="Interactive guided configuration")
    p_probe.add_argument("--dry-run", action="store_true", help="Preview configuration without saving")

    # deploy / up
    p_deploy = subparsers.add_parser("deploy", help="Deploy execution VM defined in inventory")
    p_deploy.add_argument("--vm", help="Target VM domain name")
    p_deploy.add_argument("--dry-run", action="store_true", help="Dry-run deployment preview")
    p_deploy.add_argument("--yes", "-y", action="store_true", help="Non-interactive auto-approval")

    # sync
    p_sync = subparsers.add_parser("sync", help="Synchronize project application files to VM")
    p_sync.add_argument("vm", nargs="?", help="Target VM domain name (optional)")
    p_sync.add_argument("--dry-run", action="store_true", help="Preview rsync differential file sync")
    p_sync.add_argument("--delete", action="store_true", help="Delete extraneous files in target VM")

    # connect
    p_connect = subparsers.add_parser("connect", help="Connect to VM via SSH or launch IDE remote session")
    p_connect.add_argument("vm", nargs="?", help="Target VM domain name")
    p_connect.add_argument("--ide", choices=["vscode", "cursor"], help="Open remote IDE session directly")

    # preflight
    p_preflight = subparsers.add_parser("preflight", help="Validate pre-flight deployability gates")
    p_preflight.add_argument("vm_name", help="Domain name of target VM")

    # diagnose
    p_diag = subparsers.add_parser("diagnose", help="Diagnose VM workload or proxy socket issues")
    p_diag.add_argument("vm_name", help="Domain name of target VM")
    p_diag.add_argument("--app-name", help="Application display name")

    # drift
    p_drift = subparsers.add_parser("drift", help="Audit configuration drift against inventory SSOT")
    p_drift.add_argument("vm_name", help="Domain name of target VM")

    # snapshot
    p_snap = subparsers.add_parser("snapshot", help="Create, revert, list, delete, or flatten VM disk snapshots")
    p_snap.add_argument("vm_name", help="Domain name of target VM")
    p_snap.add_argument("action", choices=["create", "revert", "rollback", "list", "delete", "flatten"], help="Snapshot action")
    p_snap.add_argument("snapshot_name", nargs="?", default="", help="Snapshot name (required for 'delete'; optional fresh baseline name for 'flatten')")
    p_snap.add_argument("--force", action="store_true", help="Confirm destructive snapshot actions (flatten or deleting baseline snapshot)")
    p_snap.add_argument("--dry-run", action="store_true", help="Preview snapshot action without modifying hypervisor")

    # audit-security
    p_sec = subparsers.add_parser("audit-security", help="Audit VM credential isolation and workstation zero-workload invariant")
    p_sec.add_argument("vm_name", help="Domain name of target VM")
    p_sec.add_argument("--app-name", help="Optional application display name")

    # exec
    p_exec = subparsers.add_parser("exec", help="Execute a shell command inside an isolated guest VM")
    p_exec.add_argument("vm_name", help="Domain name of target VM")
    p_exec.add_argument("--workdir", "-w", help="Working directory inside the guest VM")
    p_exec.add_argument("--timeout", "-t", type=int, default=120, help="Command timeout in seconds (default: 120)")
    p_exec.add_argument("cmd", nargs=argparse.REMAINDER, help="Command to run (prefix with '--')")

    # bake-image
    p_bake = subparsers.add_parser("bake-image", help="Pre-bake a golden Ubuntu 24.04 qcow2 base image on a hypervisor")
    p_bake.add_argument("host", nargs="?", default="localhost", help="Hypervisor host (default: localhost)")
    p_bake.add_argument("--force", action="store_true", help="Overwrite existing golden base image")
    p_bake.add_argument("--dry-run", action="store_true", help="Preview golden image baking plan")

    # seed-image
    p_seed = subparsers.add_parser("seed-image", help="Seed a hypervisor with an already-established golden image from an existing vmhost")
    p_seed.add_argument("host", help="Target hypervisor host to seed")
    p_seed.add_argument("--source-host", default="", help="Source hypervisor host holding the golden image (auto-discovered if omitted)")
    p_seed.add_argument("--force", action="store_true", help="Overwrite existing golden base image on target host")
    p_seed.add_argument("--dry-run", action="store_true", help="Preview golden image seeding plan")

    # add-host
    p_add_host = subparsers.add_parser("add-host", help="Discover and register a hypervisor host in inventory")
    p_add_host.add_argument("host", help="Hypervisor hostname, IP, or SSH alias")
    p_add_host.add_argument("--user", "-u", default="", help="SSH user (if remote)")
    p_add_host.add_argument("--port", "-p", type=int, default=22, help="SSH port (default: 22)")
    p_add_host.add_argument("--key", "-i", default="", help="Path to SSH private key")
    p_add_host.add_argument("--seed-image", action="store_true", help="Seed the hypervisor with an established golden image from an existing vmhost")
    p_add_host.add_argument("--seed-from", default="", help="Explicit source vmhost for --seed-image (auto-discovered if omitted)")
    p_add_host.add_argument("--force-seed", action="store_true", help="Overwrite an existing golden image on target host when seeding")
    p_add_host.add_argument("--dry-run", action="store_true", help="Preview host discovery (and seeding if requested) without writing")

    # hosts
    p_hosts = subparsers.add_parser("hosts", help="List registered hypervisors and their resource capacity")
    p_hosts.add_argument("--live", action="store_true", help="Probe hypervisors live for current available RAM and CPU load")

    # update
    p_update = subparsers.add_parser("update", help="Update VM resources, ports, or post-deploy command in inventory SSOT")
    p_update.add_argument("vm_name", help="Domain name of target VM")
    p_update.add_argument("--vcpu", type=int, default=0, help="New virtual CPU count")
    p_update.add_argument("--memory-mib", type=int, default=0, help="New RAM allocation in MiB")
    p_update.add_argument("--disk-gib", type=int, default=0, help="New virtual disk size in GiB")
    p_update.add_argument("--internal-port", type=int, default=0, help="New internal application port")
    p_update.add_argument("--external-port", type=int, default=0, help="New hypervisor proxy external port")
    p_update.add_argument("--post-deploy", default=None, help="New post-deploy command (pass empty string to clear)")
    p_update.add_argument("--post-deploy-mode", choices=("background", "foreground"), default=None, help="Wait for a finite hook or launch a background workload")
    p_update.add_argument("--app-name", default="", help="Optional repository name on a multi-app VM")

    # mcp-connect-app (arguments are forwarded to connect_airlock.sh; intercepted before parsing)
    subparsers.add_parser(
        MCP_CONNECT_APP_CMD,
        help="Register the airlock MCP server in a project's IDE/agent configs (forwards args to connect_airlock.sh; try 'airlock mcp-connect-app --help')",
        add_help=False,
    )

    # purge
    p_purge = subparsers.add_parser("purge", help="Permanently remove a VM domain, disks, snapshots, DHCP lease, proxies, and SSH config")
    p_purge.add_argument("vm_name", help="Domain name of target VM")
    p_purge.add_argument("--dry-run", action="store_true", help="Preview purge actions without modifying hypervisor or workstation")
    p_purge.add_argument("--purge-ssh-keys", action="store_true", help="Also delete the VM's dedicated workstation SSH keypair")
    p_purge.add_argument("--yes", "-y", action="store_true", help="Skip interactive confirmation prompt")

    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0

    commands = {
        "ping": cmd_ping,
        "list": cmd_list,
        "hosts": cmd_hosts,
        "status": cmd_status,
        "probe": cmd_probe,
        "deploy": cmd_deploy,
        "update": cmd_update,
        "purge": cmd_purge,
        "sync": cmd_sync,
        "connect": cmd_connect,
        "preflight": cmd_preflight,
        "diagnose": cmd_diagnose,
        "drift": cmd_drift,
        "snapshot": cmd_snapshot,
        "audit-security": cmd_audit_security,
        "exec": cmd_exec,
        "bake-image": cmd_bake_image,
        "seed-image": cmd_seed_image,
        "add-host": cmd_add_host,
    }

    handler = commands.get(args.command)
    if handler:
        return handler(args)
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
