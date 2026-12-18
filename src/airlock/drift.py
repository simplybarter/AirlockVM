"""AirlockVM Configuration Drift Detection & Reconciliation Engine.

Compares live hypervisor domain and systemd proxy socket states against
the Single Source of Truth (inventory/{vmhost}/{vm}/vm.yaml) to detect drift,
and offers automated reconciliation.
"""

from __future__ import annotations

from pathlib import Path
import shlex
import subprocess
from typing import Any
import xml.etree.ElementTree as ET

from airlock.inventory import find_vm_yaml, get_primary_inventory_dir
from airlock.transport import get_python_bin, resolve_asset_path, run_host_cmd

AIRLOCK_ROOT = Path(__file__).resolve().parents[2]
INVENTORY_DIR = get_primary_inventory_dir()
ADD_HOST_SCRIPT = resolve_asset_path(".agents/skills/airlock_inventory/scripts/add_vmhost.py", AIRLOCK_ROOT)
DEPLOY_SCRIPT = resolve_asset_path(".agents/skills/airlock_deploy/scripts/deploy_vm.py", AIRLOCK_ROOT)
PYTHON_BIN = get_python_bin(AIRLOCK_ROOT)


def _ssh_cmd(host: str, command: str, timeout: int = 5) -> tuple[int, str, str]:
    """Executes a command locally or on a remote hypervisor via SSH."""
    return run_host_cmd(host, command, timeout=timeout)


def _find_vm_yaml(vm_name: str) -> tuple[Path | None, dict[str, Any] | None]:
    return find_vm_yaml(vm_name)


def audit_vm_drift(vm_name: str) -> dict[str, Any]:
    """Audits live hypervisor domain and proxy state against inventory SSOT."""
    yaml_path, doc = _find_vm_yaml(vm_name)
    if not yaml_path or not doc:
        return {"success": False, "error": f"VM '{vm_name}' not found in inventory."}

    vm_data = doc.get("vm", {})
    vmhost = vm_data.get("host", "remotehost")
    expected_state = vm_data.get("state", "not provisioned")
    res = vm_data.get("resources", {})
    expected_vcpu = int(res.get("vcpu", 4))
    expected_ram = int(res.get("memory_mib", 2048))
    bp = vm_data.get("blueprint", {})
    expected_proxy_port = bp.get("proxy_external_port")

    # 1. Query live libvirt domain (rootless qemu:///system first, fallback to sudo)
    q_vm = shlex.quote(vm_name)
    rc, xml_str, _ = _ssh_cmd(vmhost, f"virsh -c qemu:///system dumpxml {q_vm} 2>/dev/null || sudo -n virsh dumpxml {q_vm} 2>/dev/null")
    domain_defined = rc == 0 and bool(xml_str.strip())

    drift_items: list[dict[str, Any]] = []

    if not domain_defined:
        drift_items.append({
            "category": "domain_presence",
            "attribute": "libvirt_domain",
            "inventory_value": "defined in inventory",
            "live_value": "not yet provisioned on hypervisor",
            "severity": "info" if str(expected_state).lower() == "not provisioned" else "warning",
            "message": f"VM '{vm_name}' is documented in inventory but not currently defined on hypervisor '{vmhost}'.",
        })
    else:
        # Parse XML
        try:
            root = ET.fromstring(xml_str)
            live_vcpu = int(root.findtext("vcpu") or "0")
            live_mem_kib = int(root.findtext("memory") or "0")
            live_mem_mib = live_mem_kib // 1024

            if live_vcpu != expected_vcpu:
                drift_items.append({
                    "category": "resources",
                    "attribute": "vcpu",
                    "inventory_value": expected_vcpu,
                    "live_value": live_vcpu,
                    "severity": "warning",
                    "message": f"vCPU allocation drift: inventory specifies {expected_vcpu}, but live domain has {live_vcpu}.",
                })

            if abs(live_mem_mib - expected_ram) > 64:
                drift_items.append({
                    "category": "resources",
                    "attribute": "memory_mib",
                    "inventory_value": expected_ram,
                    "live_value": live_mem_mib,
                    "severity": "warning",
                    "message": f"Memory allocation drift: inventory specifies {expected_ram} MiB, but live domain has {live_mem_mib} MiB.",
                })

            # Check live execution state
            rc_st, live_state, _ = _ssh_cmd(vmhost, f"virsh -c qemu:///system domstate {q_vm} 2>/dev/null || sudo -n virsh domstate {q_vm} 2>/dev/null")
            if rc_st == 0 and live_state:
                norm_live = live_state.lower().strip()
                norm_exp = expected_state.lower().strip()
                if norm_live != norm_exp:
                    drift_items.append({
                        "category": "state",
                        "attribute": "execution_state",
                        "inventory_value": expected_state,
                        "live_value": live_state,
                        "severity": "info",
                        "message": f"State mismatch: inventory recorded '{expected_state}', live state is '{live_state}'.",
                    })
        except Exception as e:
            drift_items.append({
                "category": "parse_error",
                "attribute": "xml",
                "inventory_value": "valid",
                "live_value": str(e),
                "severity": "warning",
                "message": f"Error parsing domain XML: {e}",
            })

    # 2. Check hypervisor systemd proxy socket state (system or user systemd)
    if expected_proxy_port:
        socket_unit = f"{vm_name}-p{int(expected_proxy_port)}-proxy.socket"
        q_sock = shlex.quote(socket_unit)
        sock_cmd = (
            f"if [ \"$(systemctl is-active {q_sock} 2>/dev/null)\" = \"active\" ]; then echo active; "
            f"elif [ \"$(XDG_RUNTIME_DIR=\"/run/user/$(id -u)\" systemctl --user is-active {q_sock} 2>/dev/null)\" = \"active\" ]; then echo active; "
            f"else echo inactive; fi"
        )
        rc_sock, sock_status, _ = _ssh_cmd(vmhost, sock_cmd)
        if sock_status != "active" and expected_state == "running":
            drift_items.append({
                "category": "proxy",
                "attribute": "socket_forwarder",
                "inventory_value": f"active on port {expected_proxy_port}",
                "live_value": sock_status,
                "severity": "warning",
                "message": f"Hypervisor proxy socket '{socket_unit}' is {sock_status} while VM is running.",
            })

    has_drift = any(d["severity"] in ("warning", "error") for d in drift_items)
    return {
        "success": True,
        "vm_name": vm_name,
        "host": vmhost,
        "has_drift": has_drift,
        "total_drift_items": len(drift_items),
        "drift_items": drift_items,
        "domain_provisioned": domain_defined,
        "message": (
            f"Configuration drift detected on '{vm_name}' ({len(drift_items)} discrepancy items)."
            if has_drift
            else f"No configuration drift detected for '{vm_name}' on '{vmhost}'. Specifications are synchronized."
        ),
    }


def reconcile_vm_drift(vm_name: str, strategy: str = "refresh_inventory") -> dict[str, Any]:
    """Reconciles detected drift between inventory SSOT and live hypervisor.

    Strategies:
    - 'refresh_inventory': Re-discovers live hypervisor state and updates inventory/{vmhost}/{vm}/vm.yaml.
    - 'enforce_specification': Re-runs deploy_vm to push inventory specifications to the hypervisor.
    """
    yaml_path, doc = _find_vm_yaml(vm_name)
    if not yaml_path or not doc:
        return {"success": False, "error": f"VM '{vm_name}' not found."}

    vmhost = doc.get("vm", {}).get("host", "remotehost")

    if strategy == "refresh_inventory":
        cmd = [str(PYTHON_BIN), str(ADD_HOST_SCRIPT), vmhost, "--vm", vm_name]
        proc = subprocess.run(cmd, cwd=AIRLOCK_ROOT, capture_output=True, text=True)
        return {
            "success": proc.returncode == 0,
            "strategy": strategy,
            "vm_name": vm_name,
            "host": vmhost,
            "stdout": proc.stdout.strip(),
            "message": f"Refreshed inventory record for '{vm_name}' from live hypervisor.",
        }
    elif strategy == "enforce_specification":
        cmd = [str(PYTHON_BIN), str(DEPLOY_SCRIPT), "--vm", vm_name, "--yes"]
        proc = subprocess.run(cmd, cwd=AIRLOCK_ROOT, capture_output=True, text=True)
        return {
            "success": proc.returncode == 0,
            "strategy": strategy,
            "vm_name": vm_name,
            "host": vmhost,
            "stdout": proc.stdout.strip(),
            "message": f"Applied inventory specification for '{vm_name}' to hypervisor.",
        }
    else:
        return {"success": False, "error": f"Invalid strategy '{strategy}'. Use 'refresh_inventory' or 'enforce_specification'."}
