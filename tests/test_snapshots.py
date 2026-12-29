from datetime import datetime, timezone
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from sqlalchemy import inspect as sa_inspect, select, text
from sqlalchemy.orm import Session

from custos.backend_health import set_health
from custos.backend_setup import SetupError
from custos.database import (AuditEvent, BackendConfig, Base, Grant, Operation, RemoteSystem,
                             ResourceGroup, Tenant, TenantMember, VM, VMOperationLock,
                             create_db_engine, ensure_schema_upgrades)
from custos.local_identity import create_local_user
from custos.providers.nutanix import execute as nutanix_execute, list_snapshots as nutanix_list_snapshots
from custos.vm_actions import execute, list_snapshots, observe
from custos.worker import run_operation
from web.app import create_app


class VMwareSnapshotActionTests(unittest.TestCase):
    def setUp(self):
        self.remote = SimpleNamespace(provider="vcenter", endpoint="https://vc.test", service_username="shared")
        self.config = SimpleNamespace(encrypted_password="encrypted", trusted_pem=None, vcenter_uid="vc-uuid")
        self.record = SimpleNamespace(provider_ref="vm-1", provider_uid="vm-uuid")

        self.snap_child_obj = Mock(_moId="snapshot-2")
        self.snap_root_obj = Mock(_moId="snapshot-1")
        child_node = SimpleNamespace(
            snapshot=self.snap_child_obj, name="after-upgrade", description="post patch",
            createTime=datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc), state="poweredOn",
            childSnapshotList=[],
        )
        root_node = SimpleNamespace(
            snapshot=self.snap_root_obj, name="before-patch", description="pre patch",
            createTime=datetime(2026, 12, 29, 10, 0, tzinfo=timezone.utc), state="poweredOn",
            childSnapshotList=[child_node],
        )

        self.vm = Mock()
        self.vm.config.instanceUuid, self.vm.config.template = "vm-uuid", False
        self.vm.runtime.powerState = "poweredOn"
        self.vm.guest.toolsRunningStatus = "guestToolsRunning"
        self.vm.snapshot = SimpleNamespace(rootSnapshotList=[root_node], currentSnapshot=self.snap_child_obj)

        patches = [
            patch("custos.vm_actions.origin", return_value=SimpleNamespace(hostname="vc.test", port=443)),
            patch("custos.vm_actions.decrypt", return_value="secret"),
            patch("custos.vm_actions.Disconnect"),
            patch("custos.vm_actions.SmartConnect"),
            patch("custos.vm_actions.vim.VirtualMachine", return_value=self.vm),
        ]
        self.mocks = [p.start() for p in patches]
        for p in patches:
            self.addCleanup(p.stop)
        content = self.mocks[3].return_value.RetrieveContent.return_value
        content.about.instanceUuid = "vc-uuid"
        content.authorizationManager.HasPrivilegeOnEntity.return_value = [True]

    def test_list_snapshots_walks_tree_and_marks_current(self):
        items = list_snapshots(self.remote, self.config, self.record)
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]["id"], "snapshot-1")
        self.assertEqual(items[0]["depth"], 0)
        self.assertFalse(items[0]["current"])
        self.assertEqual(items[1]["id"], "snapshot-2")
        self.assertEqual(items[1]["depth"], 1)
        self.assertTrue(items[1]["current"])
        self.assertNotIn("_obj", items[0])

    def test_create_snapshot_uses_custom_name_and_description(self):
        task = self.vm.CreateSnapshot_Task.return_value
        task._moId, task.info.state = "task-snap-1", "success"
        result = execute(self.remote, self.config, self.record, "snapshot", "op-1", Mock(),
                         params={"name": "before-kernel-patch", "description": "CHG12345"})
        self.assertEqual(result, "succeeded")
        kwargs = self.vm.CreateSnapshot_Task.call_args.kwargs
        self.assertEqual(kwargs["name"], "before-kernel-patch")
        self.assertIn("CHG12345", kwargs["description"])
        self.assertIn("op-1", kwargs["description"])

    def test_revert_snapshot_validates_vm_tree_and_blocks_foreign_snapshot_id(self):
        task = self.snap_root_obj.RevertToSnapshot_Task.return_value
        task._moId, task.info.state = "task-rev-1", "success"
        callback = Mock()
        result = execute(self.remote, self.config, self.record, "snapshot_revert", "op-rev", callback,
                         params={"snapshot_id": "snapshot-1"})
        self.assertEqual(result, "succeeded")
        callback.assert_called_once_with("task-rev-1")
        self.snap_root_obj.RevertToSnapshot_Task.assert_called_once()

        # Cross-VM snapshot moId injection must fail before any provider call.
        with self.assertRaisesRegex(SetupError, "not found on this VM"):
            execute(self.remote, self.config, self.record, "snapshot_revert", "op-bad", Mock(),
                    params={"snapshot_id": "snapshot-999-other-vm"})

    def test_delete_snapshot_uses_remove_task_without_children(self):
        task = self.snap_child_obj.RemoveSnapshot_Task.return_value
        task._moId, task.info.state = "task-del-1", "success"
        result = execute(self.remote, self.config, self.record, "snapshot_delete", "op-del", Mock(),
                         params={"snapshot_id": "snapshot-2"})
        self.assertEqual(result, "succeeded")
        self.snap_child_obj.RemoveSnapshot_Task.assert_called_once_with(removeChildren=False)

    def test_observe_accepts_snapshot_entity_for_revert_and_delete(self):
        op = SimpleNamespace(action="snapshot_delete", provider_task="task-del-1",
                             params={"snapshot_id": "snapshot-2"})
        task_obj = SimpleNamespace(info=SimpleNamespace(entity=SimpleNamespace(_moId="snapshot-2"), state="success"))
        with patch("custos.vm_actions.vim.Task", return_value=task_obj):
            self.assertEqual(observe(self.remote, self.config, self.record, op), "succeeded")


class NutanixSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.uid = str(uuid4())
        self.remote = SimpleNamespace(provider="nutanix", endpoint="https://pc.test:9440", service_username="svc")
        self.config = SimpleNamespace(vcenter_uid="nutanix:pc-1", scope={"vm_uids": [self.uid]},
                                      trusted_pem=None, encrypted_password="enc")
        self.vm = SimpleNamespace(id="vm", provider_uid=self.uid, provider_ref=self.uid)

    def test_list_revert_and_delete_on_nutanix(self):
        other_vm = str(uuid4())
        rp_single = {
            "extId": "rp-1", "name": "before-patch", "creationTime": "2026-12-29T10:00:00Z",
            "expirationTime": "2027-01-05T10:00:00Z", "recoveryPointType": "CRASH_CONSISTENT",
            "vmRecoveryPoints": [{"extId": "vm-rp-1", "vmExtId": self.uid}],
        }
        rp_shared = {
            "extId": "rp-shared", "name": "multi-vm",
            "vmRecoveryPoints": [{"extId": "vm-rp-a", "vmExtId": self.uid}, {"extId": "vm-rp-b", "vmExtId": other_vm}],
        }
        rp_foreign = {
            "extId": "rp-other", "name": "other-vm-only",
            "vmRecoveryPoints": [{"extId": "vm-rp-z", "vmExtId": other_vm}],
        }
        rp_map = {"rp-1": rp_single, "rp-shared": rp_shared, "rp-other": rp_foreign}

        calls = []
        def fake_request(method, path, **kwargs):
            calls.append((method, path, kwargs))
            if method == "GET" and path.startswith("/api/dataprotection/v4.0/config/recovery-points/"):
                rp_id = path.rsplit("/", 1)[-1]
                return Mock(headers={"ETag": "rp-etag-1"}, json=Mock(return_value={"data": rp_map[rp_id]}))
            return Mock(json=Mock(return_value={"data": {"extId": "task-1"}}))

        client = Mock()
        client.identity.return_value = "pc-1"
        client.vm.return_value = Mock(headers={"ETag": "vm-etag-1"}, json=Mock(return_value={
            "data": {"extId": self.uid, "powerState": "ON", "guestTools": {"isReachable": True}}}))
        client.list.return_value = [rp_single, rp_shared]
        client.request.side_effect = fake_request
        client.task_result.return_value = "succeeded"

        with patch("custos.providers.nutanix.client_for") as factory:
            factory.return_value.__enter__.return_value = client
            snaps = nutanix_list_snapshots(self.remote, self.config, self.vm)
            self.assertEqual([s["id"] for s in snaps], ["rp-1", "rp-shared"])

            # In-place VM revert uses vmRecoveryPointExtId + VM ETag.
            cb = Mock()
            res = nutanix_execute(self.remote, self.config, self.vm, "snapshot_revert", "op-rev", cb,
                                  params={"snapshot_id": "rp-1"})
            self.assertEqual(res, "succeeded")
            cb.assert_called_once_with("task-1")
            method, path, kwargs = calls[-1]
            self.assertEqual(method, "POST")
            self.assertEqual(path, f"/api/vmm/v4.0/ahv/config/vms/{self.uid}/$actions/revert")
            self.assertEqual(kwargs["json"], {"vmRecoveryPointExtId": "vm-rp-1"})
            self.assertEqual(kwargs["headers"]["If-Match"], "vm-etag-1")

            # Cross-VM recovery point revert must fail closed.
            with self.assertRaisesRegex(SetupError, "valid snapshot for this VM"):
                nutanix_execute(self.remote, self.config, self.vm, "snapshot_revert", "op-bad", Mock(),
                                params={"snapshot_id": "rp-other"})

            # Multi-VM recovery point must not be deletable from a single VM view.
            with self.assertRaisesRegex(SetupError, "exclusively"):
                nutanix_execute(self.remote, self.config, self.vm, "snapshot_delete", "op-2", Mock(),
                                params={"snapshot_id": "rp-shared"})

            # Single-VM recovery point delete sends DELETE with recovery-point ETag.
            res = nutanix_execute(self.remote, self.config, self.vm, "snapshot_delete", "op-3", Mock(),
                                  params={"snapshot_id": "rp-1"})
            self.assertEqual(res, "succeeded")
            method, path, kwargs = calls[-1]
            self.assertEqual(method, "DELETE")
            self.assertEqual(path, "/api/dataprotection/v4.0/config/recovery-points/rp-1")
            self.assertEqual(kwargs["headers"]["If-Match"], "rp-etag-1")


class SnapshotWebAndWorkerTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app({"TESTING": True, "SECRET_KEY": "test", "DATABASE_URL": "sqlite://"})
        self.engine = self.app.extensions["custos_engine"]
        self.addCleanup(self.engine.dispose)
        Base.metadata.create_all(self.engine)
        with Session(self.engine) as db, db.begin():
            op_user = create_local_user(db, "operator", "Operator", "long operator password")
            ro_user = create_local_user(db, "viewer", "Viewer", "long viewer password")
            self.op_id, self.ro_id = op_user.id, ro_user.id
            db.add_all([
                Tenant(id="t", name="Tenant"),
                RemoteSystem(id="vc", name="VC", provider="vcenter", endpoint="https://vc.test",
                             service_username="shared", credential_ref="ref"),
            ])
            db.flush()
            db.add_all([
                BackendConfig(remote_system_id="vc", version="9.x", vcenter_uid="vc-uuid",
                              encrypted_password="enc", scope={"vm_uids": ["vm-uuid"]}),
                VM(id="vm", tenant_id="t", remote_system_id="vc", provider_uid="vm-uuid",
                   provider_ref="vm-1", inventory_name="App01", power_state="POWERED_ON"),
                ResourceGroup(id="rg", tenant_id="t", name="VMs", mode="dynamic", rule={"remote_system_id": "vc"}),
            ])
            db.flush()
            for uid in [self.op_id, self.ro_id]:
                db.add(TenantMember(tenant_id="t", principal_id=uid))
                db.add(Grant(tenant_id="t", principal_id=uid, group_id="rg", action="view"))
            db.add(Grant(tenant_id="t", principal_id=self.op_id, group_id="rg", action="snapshot"))
            set_health(db, "vc", True)
        self.client = self.app.test_client()

    def sign_in(self, uid):
        with self.client.session_transaction(base_url="https://localhost") as cookie:
            cookie["principal_id"], cookie["csrf"] = uid, "csrf-token"

    def test_readonly_user_can_view_snapshots_but_cannot_mutate(self):
        self.sign_in(self.ro_id)
        fake_snaps = [{"id": "snapshot-1", "name": "before-patch", "description": "test",
                       "created_at": "2026-12-29T10:00:00+00:00", "state": "poweredOn", "current": True, "depth": 0}]
        with patch("web.snapshots.list_snapshots", return_value=fake_snaps):
            resp = self.client.get("/vms/vm/snapshots", base_url="https://localhost")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("before-patch", resp.text)
        self.assertNotIn("Restore / Revert", resp.text)
        for endpoint in ["/vms/vm/snapshots/create", "/vms/vm/snapshots/revert", "/vms/vm/snapshots/delete"]:
            post = self.client.post(endpoint, base_url="https://localhost", data={
                "csrf": "csrf-token", "confirm": "yes", "idempotency_key": "k" * 20, "snapshot_id": "snapshot-1"})
            self.assertEqual(post.status_code, 403)

    def test_operator_queues_and_worker_executes_revert_and_delete(self):
        self.sign_in(self.op_id)
        resp = self.client.post("/vms/vm/snapshots/revert", base_url="https://localhost", data={
            "csrf": "csrf-token", "confirm": "yes", "idempotency_key": "revert-key-1234567890",
            "snapshot_id": "snapshot-1", "snapshot_name": "before-patch",
        })
        self.assertEqual(resp.status_code, 302)
        with Session(self.engine) as db:
            op = db.scalar(select(Operation))
            self.assertEqual(op.action, "snapshot_revert")
            self.assertEqual(op.params["snapshot_id"], "snapshot-1")
            op_id = op.id
            self.assertIsNotNone(db.get(VMOperationLock, "vm"))

        captured = {}
        def fake_exec(remote, config, vm, action, correlation, cb, params=None):
            captured["action"] = action
            captured["params"] = params
            cb("task-rev-99")
            return "succeeded"

        with patch("custos.worker.execute", side_effect=fake_exec):
            run_operation(self.engine, op_id)

        self.assertEqual(captured["action"], "snapshot_revert")
        self.assertEqual(captured["params"]["snapshot_id"], "snapshot-1")
        with Session(self.engine) as db:
            self.assertIsNone(db.get(VMOperationLock, "vm"))
            self.assertEqual(db.get(Operation, op_id).status, "succeeded")
            event = db.scalar(select(AuditEvent).where(AuditEvent.event == "vm.snapshot_revert", AuditEvent.outcome == "succeeded"))
            self.assertIsNotNone(event)
            self.assertIn("before-patch", event.detail)

    def test_schema_upgrade_adds_params_column_to_legacy_operations_table(self):
        engine = create_db_engine("sqlite://")
        self.addCleanup(engine.dispose)
        with engine.begin() as conn:
            conn.execute(text("CREATE TABLE operations (id VARCHAR(36) PRIMARY KEY, action VARCHAR(30))"))
        ensure_schema_upgrades(engine)
        cols = {c["name"] for c in sa_inspect(engine).get_columns("operations")}
        self.assertIn("params", cols)
