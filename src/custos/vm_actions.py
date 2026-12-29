"""Allowlisted VM actions executed with the registered shared provider identity."""
import time
from pyVim.connect import SmartConnect, Disconnect
from pyVmomi import vim
from custos.backend_setup import PRIVILEGES, SetupError, decrypt, origin, tls_context

EXECUTABLE = frozenset({"start", "stop", "reboot", "reset", "snapshot", "snapshot_revert", "snapshot_delete"})
ACTION_PRIVILEGES = {
    **PRIVILEGES,
    "snapshot_revert": "VirtualMachine.State.RevertToSnapshot",
    "snapshot_delete": "VirtualMachine.State.RemoveSnapshot",
}


def _walk_vmware_snapshots(nodes, current_id, depth=0):
    items = []
    for node in nodes or []:
        snap_obj = getattr(node, "snapshot", None)
        snap_id = getattr(snap_obj, "_moId", None)
        if snap_id:
            created = getattr(node, "createTime", None)
            items.append({
                "id": snap_id,
                "name": str(getattr(node, "name", "") or snap_id),
                "description": str(getattr(node, "description", "") or ""),
                "created_at": created.isoformat() if hasattr(created, "isoformat") else str(created or ""),
                "state": str(getattr(node, "state", "") or ""),
                "current": bool(current_id and snap_id == current_id),
                "depth": depth,
                "_obj": snap_obj,
            })
        items.extend(_walk_vmware_snapshots(getattr(node, "childSnapshotList", None), current_id, depth + 1))
    return items


def list_snapshots(remote, config, vm_record):
    """Return read-only snapshot metadata belonging exclusively to vm_record."""
    if remote.provider == "nutanix":
        from custos.providers.nutanix import list_snapshots as list_nutanix_snapshots
        return list_nutanix_snapshots(remote, config, vm_record)
    service = None
    try:
        parsed = origin(remote.endpoint)
        service = SmartConnect(host=parsed.hostname, port=parsed.port or 443,
            user=remote.service_username, pwd=decrypt(config.encrypted_password),
            sslContext=tls_context(config.trusted_pem), httpConnectionTimeout=20)
        content = service.RetrieveContent()
        if content.about.instanceUuid != config.vcenter_uid:
            raise SetupError("Provider identity changed")
        vm = vim.VirtualMachine(vm_record.provider_ref, service._stub)
        if vm.config.instanceUuid != vm_record.provider_uid or vm.config.template:
            raise SetupError("VM identity changed or target is a template")
        if not vm.snapshot:
            return []
        current_id = getattr(getattr(vm.snapshot, "currentSnapshot", None), "_moId", None)
        nodes = _walk_vmware_snapshots(vm.snapshot.rootSnapshotList, current_id)
        return [{k: v for k, v in item.items() if k != "_obj"} for item in nodes]
    except SetupError:
        raise
    except Exception:
        raise SetupError("Unable to read VM snapshots from vCenter") from None
    finally:
        if service:
            try:
                Disconnect(service)
            except Exception:
                pass


def observe(remote, config, vm_record, operation):
    """Read-only reconciliation. Never infer guest reboot completion from Tools alone."""
    if remote.provider == "nutanix":
        from custos.providers.nutanix import observe as observe_nutanix
        return observe_nutanix(remote, config, vm_record, operation)
    service = None
    try:
        parsed = origin(remote.endpoint)
        service = SmartConnect(host=parsed.hostname, port=parsed.port or 443,
            user=remote.service_username, pwd=decrypt(config.encrypted_password),
            sslContext=tls_context(config.trusted_pem), httpConnectionTimeout=20)
        content = service.RetrieveContent()
        vm = vim.VirtualMachine(vm_record.provider_ref, service._stub)
        if content.about.instanceUuid != config.vcenter_uid or vm.config.instanceUuid != vm_record.provider_uid:
            return None
        if operation.provider_task:
            task = vim.Task(operation.provider_task, service._stub)
            info = task.info
            allowed_entities = {vm_record.provider_ref}
            params = getattr(operation, "params", None) or {}
            if operation.action in {"snapshot_revert", "snapshot_delete"} and params.get("snapshot_id"):
                allowed_entities.add(params["snapshot_id"])
            if not info.entity or info.entity._moId not in allowed_entities:
                return None
            return {"success": "succeeded", "error": "failed"}.get(str(info.state))
        if operation.action == "stop" and str(vm.runtime.powerState) == "poweredOff":
            return "succeeded"
        return None
    except Exception:
        return None
    finally:
        if service:
            try:
                Disconnect(service)
            except Exception:
                pass


def execute(remote, config, vm_record, action, operation_id, task_recorded, params=None):
    params = params or {}
    if remote.provider == "nutanix":
        from custos.providers.nutanix import execute as execute_nutanix
        return execute_nutanix(remote, config, vm_record, action, operation_id, task_recorded, params=params)
    if action not in EXECUTABLE:
        raise SetupError("Action is unavailable; console requires the isolated broker")
    parsed = origin(remote.endpoint)
    service = None
    submitted = False
    try:
        service = SmartConnect(host=parsed.hostname, port=parsed.port or 443,
            user=remote.service_username, pwd=decrypt(config.encrypted_password),
            sslContext=tls_context(config.trusted_pem), httpConnectionTimeout=20)
        content = service.RetrieveContent()
        if content.about.instanceUuid != config.vcenter_uid:
            raise SetupError("Provider identity changed")
        vm = vim.VirtualMachine(vm_record.provider_ref, service._stub)
        if vm.config.instanceUuid != vm_record.provider_uid or vm.config.template:
            raise SetupError("VM identity changed or target is a template")
        privilege = ACTION_PRIVILEGES[action]
        allowed = content.authorizationManager.HasPrivilegeOnEntity(vm,
            content.sessionManager.currentSession.key, [privilege])
        if allowed != [True]:
            raise SetupError(f"Provider permission missing or revoked ({privilege})")
        state = str(vm.runtime.powerState)
        if action == "start" and state != "poweredOff":
            raise SetupError("Start requires a powered-off VM")
        if action in {"stop", "reboot", "reset"} and state != "poweredOn":
            raise SetupError("This action requires a powered-on VM")
        if action in {"stop", "reboot"} and str(vm.guest.toolsRunningStatus) != "guestToolsRunning":
            raise SetupError("VMware Tools must be running for graceful shutdown/reboot")
        target_snapshot = None
        if action == "snapshot":
            def count(nodes):
                return sum(1 + count(n.childSnapshotList or []) for n in nodes)
            if vm.snapshot and count(vm.snapshot.rootSnapshotList or []) >= 3:
                raise SetupError("Snapshot limit reached (3); delete an existing snapshot before creating another")
        elif action in {"snapshot_revert", "snapshot_delete"}:
            snapshot_id = (params.get("snapshot_id") or "").strip()
            if not snapshot_id:
                raise SetupError("Snapshot identifier is required")
            # Always locate the snapshot inside THIS VM's own snapshot tree (never trust caller moId blindly).
            nodes = _walk_vmware_snapshots(vm.snapshot.rootSnapshotList if vm.snapshot else [], None)
            match = next((item for item in nodes if item["id"] == snapshot_id), None)
            if match is None:
                raise SetupError("Snapshot not found on this VM")
            target_snapshot = match["_obj"]
        submitted = True  # Failures from here can have ambiguous provider outcomes.
        if action == "stop":
            vm.ShutdownGuest()
            deadline = time.monotonic() + 120
            while time.monotonic() < deadline:
                if str(vm.runtime.powerState) == "poweredOff":
                    return "succeeded"
                time.sleep(1)
            return "unknown"
        if action == "reboot":
            vm.RebootGuest()
            return "accepted"
        if action == "start":
            task = vm.PowerOnVM_Task()
        elif action == "reset":
            task = vm.ResetVM_Task()
        elif action == "snapshot":
            label = (params.get("name") or "").strip()[:80]
            note = (params.get("description") or "").strip()[:300]
            snap_name = label or ("custos-" + operation_id)
            snap_desc = (note + " — " if note else "") + "Requested through Custos; correlation " + operation_id
            task = vm.CreateSnapshot_Task(name=snap_name, description=snap_desc, memory=False, quiesce=False)
        elif action == "snapshot_revert":
            task = target_snapshot.RevertToSnapshot_Task()
        else:
            task = target_snapshot.RemoveSnapshot_Task(removeChildren=False)
        task_recorded(task._moId)
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            task_state = str(task.info.state)
            if task_state == "success":
                return "succeeded"
            if task_state == "error":
                return "failed"
            time.sleep(1)
        return "unknown"
    except SetupError:
        raise
    except Exception:
        if submitted:
            return "unknown"
        raise SetupError("Provider connection or validation failed") from None
    finally:
        if service:
            try:
                Disconnect(service)
            except Exception:
                pass
