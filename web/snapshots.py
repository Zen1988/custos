"""VM snapshot management: view, create (with label/notes), revert, and delete."""
from datetime import datetime, timezone
import secrets

from flask import Blueprint, abort, current_app, redirect, render_template, request, session, url_for
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from custos.audit import record
from custos.authorization import permitted
from custos.backend_health import available
from custos.backend_setup import SetupError
from custos.database import BackendConfig, Operation, RemoteSystem, VM, VMOperationLock
from custos.vm_actions import list_snapshots

blueprint = Blueprint("snapshots", __name__)


def _queue_snapshot_op(vm_id, action, params):
    current_app.extensions["custos_csrf"]()
    actor = session.get("principal_id")
    engine = current_app.extensions["custos_engine"]
    try:
        with Session(engine) as db, db.begin():
            if not permitted(db, actor, vm_id, "view", inventory_max_age=None) or not permitted(db, actor, vm_id, "snapshot", inventory_max_age=None):
                abort(403)
            if request.form.get("confirm") != "yes":
                abort(400)
            key = request.form.get("idempotency_key", "")
            if not 16 <= len(key) <= 100:
                abort(400)
            existing = db.scalar(select(Operation).where(Operation.idempotency_key == key))
            if existing:
                if (existing.actor_id, existing.vm_id, existing.action) != (actor, vm_id, action):
                    abort(409)
                return redirect(url_for("activity.history"))
            vm = db.get(VM, vm_id)
            remote = db.scalar(select(RemoteSystem).where(RemoteSystem.id == vm.remote_system_id).with_for_update())
            if not available(db, remote.id):
                return "Backend unavailable; snapshot actions are disabled.", 409
            if action == "snapshot_revert" and remote.provider == "nutanix":
                return "Nutanix AHV v4 recovery points do not support in-place revert.", 409
            config = db.get(BackendConfig, remote.id)
            if not config or vm.provider_uid not in config.scope["vm_uids"]:
                abort(409)
            op = Operation(actor_id=actor, vm_id=vm_id, action=action,
                           created_at=datetime.now(timezone.utc), idempotency_key=key, params=params)
            db.add(op)
            db.flush()
            db.add(VMOperationLock(vm_id=vm_id, operation_id=op.id))
            db.flush()
            label = params.get("snapshot_name") or params.get("name") or params.get("snapshot_id") or ""
            record(db, "vm." + action, "queued", actor_id=actor, target=vm_id,
                   correlation_id=op.id, source_ip=request.remote_addr,
                   detail=("Snapshot " + str(label)[:80]) if label else "")
    except IntegrityError:
        return "A VM operation is already pending; check Activity before retrying.", 409
    return redirect(url_for("activity.history"))


@blueprint.get("/vms/<vm_id>/snapshots")
def view(vm_id):
    actor = session.get("principal_id")
    if not actor:
        return redirect(url_for("login"))
    error = None
    snapshots = []
    with Session(current_app.extensions["custos_engine"]) as db:
        if not permitted(db, actor, vm_id, "view", inventory_max_age=None):
            abort(403)
        vm = db.get(VM, vm_id)
        remote = db.get(RemoteSystem, vm.remote_system_id)
        config = db.get(BackendConfig, remote.id)
        backend_available = available(db, remote.id)
        lock = db.get(VMOperationLock, vm.id)
        operation = db.get(Operation, lock.operation_id) if lock else None
        can_manage = permitted(db, actor, vm_id, "snapshot", inventory_max_age=None)
        vm_name = vm.dns_name or vm.inventory_name
        provider = remote.provider
        locked = bool(lock) or not backend_available
        lock_text = "Backend unavailable" if not backend_available else ((operation.action + " · " + operation.status) if operation else "Available")
        if backend_available and config and vm.provider_uid in config.scope["vm_uids"]:
            try:
                snapshots = list_snapshots(remote, config, vm)
            except SetupError as exc:
                error = str(exc)
        else:
            error = "Backend unavailable; snapshot list cannot be refreshed."
    return render_template("snapshots.html", vm_id=vm_id, vm_name=vm_name, provider=provider,
                           snapshots=snapshots, can_manage=can_manage, locked=locked, lock_text=lock_text,
                           error=error, csrf=session["csrf"], idempotency_key=secrets.token_urlsafe(24))


@blueprint.post("/vms/<vm_id>/snapshots/create")
def create(vm_id):
    name = request.form.get("name", "").strip()
    description = request.form.get("description", "").strip()
    if len(name) > 80 or len(description) > 300:
        abort(400)
    params = {}
    if name:
        params["name"] = name
    if description:
        params["description"] = description
    return _queue_snapshot_op(vm_id, "snapshot", params)


@blueprint.post("/vms/<vm_id>/snapshots/revert")
def revert(vm_id):
    snapshot_id = request.form.get("snapshot_id", "").strip()
    snapshot_name = request.form.get("snapshot_name", "").strip()[:80]
    if not snapshot_id or len(snapshot_id) > 200:
        abort(400)
    return _queue_snapshot_op(vm_id, "snapshot_revert", {"snapshot_id": snapshot_id, "snapshot_name": snapshot_name})


@blueprint.post("/vms/<vm_id>/snapshots/delete")
def remove(vm_id):
    snapshot_id = request.form.get("snapshot_id", "").strip()
    snapshot_name = request.form.get("snapshot_name", "").strip()[:80]
    if not snapshot_id or len(snapshot_id) > 200:
        abort(400)
    return _queue_snapshot_op(vm_id, "snapshot_delete", {"snapshot_id": snapshot_id, "snapshot_name": snapshot_name})
