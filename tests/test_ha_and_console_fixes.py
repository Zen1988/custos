import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import os
from pathlib import Path
import ssl
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, MagicMock, Mock, patch

from cryptography.fernet import Fernet
from sqlalchemy import select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from custos.audit import record
from custos.backend_health import set_health
from custos.backend_setup import SetupError
from custos.clustering import worker_leader
from custos.console_gateway import console_tls_context, create_gateway, verify_thumbprint
from custos.console_tickets import _parse_nutanix_details, allowed_host
from custos.database import (AuditEvent, AuthSession, BackendConfig, Base, RemoteSystem,
                             ResourceGroup, SyslogOutbox, Tenant, TenantMember, VM, Grant, create_db_engine)
from custos.local_identity import create_local_user
from custos.rbac import RbacBase, attach, snapshot_group
from custos.worker import run_cycle_safe
from scripts.migrate_sqlite_to_postgres import migrate_metadata
from web.app import create_app
from web.console import assets_ready, console_client_mode


class ConsoleFixesTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app({"TESTING": True, "SECRET_KEY": "test", "DATABASE_URL": "sqlite://"})
        self.engine = self.app.extensions["custos_engine"]
        self.addCleanup(self.engine.dispose)
        Base.metadata.create_all(self.engine)
        with Session(self.engine) as db, db.begin():
            user = create_local_user(db, "user", "User", "long test password")
            self.actor = user.id
            db.add_all([
                Tenant(id="t", name="Tenant"),
                RemoteSystem(id="vc", name="VC", provider="vcenter", endpoint="https://vc.test",
                             service_username="operator", credential_ref="ref"),
            ])
            db.flush()
            db.add_all([
                VM(id="vm", tenant_id="t", remote_system_id="vc", provider_uid="uuid", provider_ref="vm-1",
                   inventory_name="App", power_state="POWERED_ON"),
                BackendConfig(remote_system_id="vc", version="9.x", vcenter_uid="vc-uuid",
                              encrypted_password="encrypted", scope={"vm_uids": ["uuid"]}),
                ResourceGroup(id="r", tenant_id="t", name="VMs", mode="dynamic", rule={"remote_system_id": "vc"}),
                AuthSession(id="login", principal_id=user.id, expires_at=datetime.now(timezone.utc) + timedelta(minutes=15)),
            ])
            db.flush()
            db.add(TenantMember(tenant_id="t", principal_id=user.id))
            for action in ["view", "console"]:
                db.add(Grant(tenant_id="t", principal_id=user.id, group_id="r", action=action))
            set_health(db, "vc", True)
        self.client = self.app.test_client()
        with self.client.session_transaction(base_url="https://localhost") as cookie:
            cookie["principal_id"], cookie["login_id"], cookie["csrf"] = self.actor, "login", "csrf"

    def test_vmware_falls_back_to_bundled_novnc_without_webmks_assets(self):
        with tempfile.TemporaryDirectory() as empty_dir, patch.dict(os.environ, {
            "CUSTOS_PUBLIC_ORIGIN": "https://custos.example.com",
            "CUSTOS_CONSOLE_ALLOWED_HOSTS": "*",
            "CUSTOS_WEBMKS_ASSET_DIR": empty_dir,
        }):
            self.assertEqual(console_client_mode("vcenter"), "novnc")
            self.assertTrue(assets_ready("vcenter"))
            response = self.client.post("/vms/vm/console", base_url="https://localhost", data={"csrf": "csrf"})
            self.assertEqual(response.status_code, 200)
            self.assertIn("/console-assets/novnc/core/rfb.js", response.text)
            self.assertIn('"wsProtocols": ["binary"]', response.text)

    def test_vmware_prefers_webmks_when_sdk_files_present(self):
        with tempfile.TemporaryDirectory() as sdk_dir:
            for name in ["wmks.min.js", "jquery.min.js", "jquery-ui.min.js", "wmks-all.css"]:
                (Path(sdk_dir) / name).write_text("stub", encoding="utf-8")
            with patch.dict(os.environ, {
                "CUSTOS_PUBLIC_ORIGIN": "https://custos.example.com",
                "CUSTOS_CONSOLE_ALLOWED_HOSTS": "*",
                "CUSTOS_WEBMKS_ASSET_DIR": sdk_dir,
            }):
                self.assertEqual(console_client_mode("vcenter"), "webmks")
                response = self.client.post("/vms/vm/console", base_url="https://localhost", data={"csrf": "csrf"})
                self.assertEqual(response.status_code, 200)
                self.assertIn("/console-assets/webmks/wmks.min.js", response.text)

    def test_allowed_host_supports_wildcards_cidr_star_and_blocks_ssrf(self):
        with patch("custos.console_tickets.origin", return_value=SimpleNamespace(hostname="esxi01.lab.local", port=443)):
            with patch.dict(os.environ, {"CUSTOS_CONSOLE_ALLOWED_HOSTS": "*.lab.local,10.20.0.0/16"}):
                self.assertEqual(allowed_host("wss://esxi01.lab.local:443/ticket/abc"), "wss://esxi01.lab.local:443/ticket/abc")
                self.assertEqual(allowed_host("wss://10.20.5.9:443/ticket/abc"), "wss://10.20.5.9:443/ticket/abc")
                with self.assertRaises(SetupError):
                    allowed_host("wss://evil.other.com:443/ticket/abc")
        # Real origin() still blocks loopback even with wildcard *.
        with patch.dict(os.environ, {"CUSTOS_CONSOLE_ALLOWED_HOSTS": "*"}):
            with self.assertRaises(SetupError):
                allowed_host("wss://127.0.0.1:443/ticket/abc")
            with self.assertRaises(SetupError):
                allowed_host("wss://169.254.169.254:443/ticket/abc")

    def test_thumbprint_verification_sha1_sha256_and_tls_modes(self):
        der = b"fake-esxi-certificate-bytes"
        sha1 = ":".join(hashlib.sha1(der).hexdigest()[i:i+2] for i in range(0, 40, 2)).upper()
        sha256 = ":".join(hashlib.sha256(der).hexdigest()[i:i+2] for i in range(0, 64, 2))
        self.assertTrue(verify_thumbprint(der, sha1))
        self.assertTrue(verify_thumbprint(der, sha256))
        self.assertFalse(verify_thumbprint(der, "00" * 20))
        self.assertFalse(verify_thumbprint(b"", sha1))

        remote = SimpleNamespace(provider="vcenter")
        config = SimpleNamespace(trusted_pem=None)
        with patch.dict(os.environ, {"CUSTOS_CONSOLE_TLS_MODE": "thumbprint"}, clear=False):
            os.environ.pop("CUSTOS_CONSOLE_CA_BUNDLE", None)
            ctx, pin = console_tls_context(remote, config, {"thumbprint": sha1})
            self.assertEqual(pin, sha1)
            self.assertEqual(ctx.verify_mode, ssl.CERT_NONE)
        with patch.dict(os.environ, {"CUSTOS_CONSOLE_TLS_MODE": "insecure"}):
            ctx, pin = console_tls_context(remote, config, {"thumbprint": sha1})
            self.assertIsNone(pin)
            self.assertEqual(ctx.verify_mode, ssl.CERT_NONE)
        with patch.dict(os.environ, {"CUSTOS_CONSOLE_TLS_MODE": "strict"}):
            ctx, pin = console_tls_context(remote, config, {"thumbprint": sha1})
            self.assertIsNone(pin)
            self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)

    def test_gateway_rejects_mismatched_esxi_thumbprint_and_audits_reason(self):
        from websockets.asyncio.client import connect
        with patch.dict(os.environ, {"CUSTOS_PUBLIC_ORIGIN": "https://localhost", "CUSTOS_CONSOLE_TLS_MODE": "thumbprint"}):
            with patch("web.app.create_app", return_value=self.app):
                gateway = create_gateway()
        cookie = self.app.session_interface.get_signing_serializer(self.app).dumps({"principal_id": self.actor, "login_id": "login"})
        scope = {
            "type": "websocket", "asgi": {"version": "3.0"}, "scheme": "wss", "path": "/console/ws/sess-1",
            "raw_path": b"/console/ws/sess-1", "query_string": b"", "root_path": "", "subprotocols": ["binary"],
            "server": ("localhost", 443), "client": ("192.0.2.1", 1234),
            "headers": [(b"origin", b"https://localhost"), (b"cookie", ("session=" + cookie).encode())],
        }
        ssl_obj = Mock()
        ssl_obj.getpeercert.return_value = b"wrong-cert"
        transport = Mock()
        transport.get_extra_info.return_value = ssl_obj
        upstream = Mock(subprotocol="binary", transport=transport)

        async def run():
            queue = asyncio.Queue()
            await queue.put({"type": "websocket.connect"})
            output = []
            async def emit(msg):
                output.append(msg)
            await asyncio.wait_for(gateway(scope, queue.get, emit), timeout=5)
            return output

        closed = Mock()
        with patch("custos.console_gateway.claim", return_value=(SimpleNamespace(provider="vcenter"),
                SimpleNamespace(trusted_pem=None), SimpleNamespace(), "op")), patch(
                "custos.console_gateway.acquire", return_value={
                    "url": "wss://esxi.test:443/ticket/secret-ticket", "headers": {}, "thumbprint": "AA:" * 19 + "AA"}), patch(
                "custos.console_gateway.close_session", closed), patch.object(
                connect, "__aenter__", new=AsyncMock(return_value=upstream)), patch.object(
                connect, "__aexit__", new=AsyncMock(return_value=None)):
            output = asyncio.run(run())

        self.assertFalse(any(msg.get("type") == "websocket.accept" for msg in output))
        self.assertNotIn("secret-ticket", str(output))
        closed.assert_called_once()
        _, _, outcome, detail = closed.call_args.args
        self.assertEqual(outcome, "failed")
        self.assertIn("thumbprint", detail.lower())
        self.assertNotIn("secret-ticket", detail)

    def test_nutanix_kvpair_completion_details_parsing(self):
        kv_list = [{"name": "WsUri", "value": "console/launch/vm-1"}, {"name": "VmConsoleToken", "value": "jwt-1"}]
        self.assertEqual(_parse_nutanix_details(kv_list), {"WsUri": "console/launch/vm-1", "VmConsoleToken": "jwt-1"})
        self.assertEqual(_parse_nutanix_details({"WsUri": "a", "VmConsoleToken": "b"}), {"WsUri": "a", "VmConsoleToken": "b"})


class HaAndMigrationTests(unittest.TestCase):
    def test_healthz_and_readyz_probes(self):
        app = create_app({"TESTING": True, "SECRET_KEY": "test", "DATABASE_URL": "sqlite://"})
        engine = app.extensions["custos_engine"]
        self.addCleanup(engine.dispose)
        Base.metadata.create_all(engine)
        with patch.dict(os.environ, {"CUSTOS_PUBLIC_ORIGIN": "https://localhost"}), patch("web.app.create_app", return_value=app):
            gateway = create_gateway()

        async def http_get(path):
            messages = []
            scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "GET",
                     "scheme": "https", "path": path, "raw_path": path.encode(), "query_string": b"",
                     "root_path": "", "headers": [], "server": ("localhost", 443), "client": ("127.0.0.1", 1234)}
            async def receive():
                return {"type": "http.request", "body": b"", "more_body": False}
            async def send(msg):
                messages.append(msg)
            await gateway(scope, receive, send)
            return messages[0]["status"]

        self.assertEqual(asyncio.run(http_get("/healthz")), 200)
        self.assertEqual(asyncio.run(http_get("/readyz")), 200)
        with patch("custos.console_gateway.check_readiness", side_effect=RuntimeError("db down")):
            self.assertEqual(asyncio.run(http_get("/readyz")), 503)

    def test_postgres_engine_enables_pool_pre_ping(self):
        engine = create_db_engine("postgresql+psycopg://user:pass@pg.example.com:5432/custos")
        self.addCleanup(engine.dispose)
        self.assertTrue(engine.pool._pre_ping)

    def test_worker_leader_uses_autocommit_and_tolerates_unlock_drop(self):
        conn = MagicMock()
        conn.execute.side_effect = [Mock(scalar=Mock(return_value=True)), RuntimeError("connection dropped")]
        cm = MagicMock()
        cm.__enter__.return_value = conn
        raw_conn = MagicMock()
        raw_conn.execution_options.return_value = cm
        engine = Mock(dialect=Mock(name="postgresql"))
        engine.dialect.name = "postgresql"
        engine.connect.return_value = raw_conn

        with worker_leader(engine) as leader:
            self.assertTrue(leader)
        raw_conn.execution_options.assert_called_once_with(isolation_level="AUTOCOMMIT")

    def test_worker_cycle_safe_recovers_from_db_error(self):
        engine = Mock()
        with patch("custos.worker.run_once", side_effect=OperationalError("SELECT 1", {}, Exception("failover"))):
            self.assertFalse(run_cycle_safe(engine))
        engine.dispose.assert_called_once()

    def test_vm_locks_not_audited_and_rbac_policies_cached_per_request(self):
        with tempfile.TemporaryDirectory() as tmp:
            inv_url = "sqlite:///" + str(Path(tmp) / "inv.db")
            rbac_url = "sqlite:///" + str(Path(tmp) / "rbac.db")
            key = Fernet.generate_key().decode()
            app = create_app({"TESTING": True, "SECRET_KEY": "test", "DATABASE_URL": inv_url,
                              "RBAC_DATABASE_URL": rbac_url, "RBAC_ADMIN_DATABASE_URL": rbac_url, "RBAC_KEY": key})
            engine = app.extensions["custos_engine"]
            store = engine.custos_rbac_store
            self.addCleanup(engine.dispose)
            self.addCleanup(store.reader.dispose)
            self.addCleanup(store.writer.dispose)
            Base.metadata.create_all(engine)
            store.initialize()
            with Session(engine) as db, db.begin():
                user = create_local_user(db, "op", "Operator", "long test password")
                uid = user.id
                db.add_all([Tenant(id="t", name="T"), RemoteSystem(id="vc", name="VC", endpoint="https://vc.test",
                            service_username="svc", credential_ref="ref")])
                db.flush()
                rg = ResourceGroup(id="rg", tenant_id="t", name="All", mode="dynamic", rule={"remote_system_id": "vc"})
                db.add(rg)
                for idx in range(5):
                    db.add(VM(id=f"vm-{idx}", tenant_id="t", remote_system_id="vc", provider_uid=f"u-{idx}",
                              provider_ref=f"ref-{idx}", inventory_name=f"VM-{idx}", power_state="POWERED_ON"))
                db.flush()
                set_health(db, "vc", True)
                store.add(uid, "user", "operator", snapshot_group(db, rg))
            client = app.test_client()
            with client.session_transaction(base_url="https://localhost") as cookie:
                cookie["principal_id"], cookie["csrf"] = uid, "csrf"
            with patch.object(store, "policies", wraps=store.policies) as spy:
                self.assertEqual(client.get("/", base_url="https://localhost").status_code, 200)
                self.assertEqual(spy.call_count, 1)
            with Session(engine) as db:
                before = len(db.scalars(select(AuditEvent)).all())
            self.assertEqual(client.get("/api/vm-locks", base_url="https://localhost").status_code, 200)
            with Session(engine) as db:
                after = len(db.scalars(select(AuditEvent)).all())
            self.assertEqual(before, after)

    def test_sqlite_migration_preserves_data_and_syslog_outbox_without_duplicates(self):
        with tempfile.TemporaryDirectory() as tmp:
            src_inv = str(Path(tmp) / "src-inv.db")
            dst_inv = str(Path(tmp) / "dst-inv.db")
            src_rbac = str(Path(tmp) / "src-rbac.db")
            dst_rbac = str(Path(tmp) / "dst-rbac.db")
            e1 = create_db_engine("sqlite:///" + src_inv)
            self.addCleanup(e1.dispose)
            Base.metadata.create_all(e1)
            key = Fernet.generate_key().decode()
            store = attach(e1, read_url="sqlite:///" + src_rbac, write_url="sqlite:///" + src_rbac, key=key)
            self.addCleanup(store.reader.dispose)
            self.addCleanup(store.writer.dispose)
            store.initialize()
            with Session(e1) as db, db.begin():
                user = create_local_user(db, "admin", "Admin", "a very strong password")
                record(db, "auth.login", "ok", actor_id=user.id)
                store.add(user.id, "user", "admin")

            inv_summary = migrate_metadata(src_inv, dst_inv, Base.metadata, init_schema=True)
            rbac_summary = migrate_metadata(src_rbac, dst_rbac, RbacBase.metadata, init_schema=True)
            self.assertEqual(inv_summary["audit_events"]["copied_rows"], 1)
            self.assertEqual(inv_summary["syslog_outbox"]["copied_rows"], 1)
            self.assertEqual(rbac_summary["role_bindings"]["copied_rows"], 1)

            # Verify target DB has exact counts and refuses a second run into populated DB.
            e2 = create_db_engine("sqlite:///" + dst_inv)
            self.addCleanup(e2.dispose)
            with Session(e2) as db:
                self.assertEqual(len(db.scalars(select(AuditEvent)).all()), 1)
                self.assertEqual(len(db.scalars(select(SyslogOutbox)).all()), 1)
            with self.assertRaisesRegex(RuntimeError, "non-empty"):
                migrate_metadata(src_inv, dst_inv, Base.metadata, init_schema=True)

    def test_vsphere9_discovery_skips_templates_system_and_orphaned_vms(self):
        from custos.backend_setup import discover
        valid_vm = SimpleNamespace(
            config=SimpleNamespace(instanceUuid="vm-9-uuid", template=False, managedBy=None),
            name="app-9", _moId="vm-10",
            runtime=SimpleNamespace(powerState="poweredOn"),
            guest=None,
        )
        template_vm = SimpleNamespace(
            config=SimpleNamespace(instanceUuid="tpl-uuid", template=True, managedBy=None),
            name="ubuntu-template", _moId="vm-11",
        )
        supervisor_vm = SimpleNamespace(
            config=SimpleNamespace(instanceUuid="wcp-uuid", template=False,
                                   managedBy=SimpleNamespace(extensionKey="com.vmware.wcp")),
            name="SupervisorControlPlaneVM", _moId="vm-12",
        )
        orphaned_vm = SimpleNamespace(config=None, name="orphaned", _moId="vm-13")

        with patch("custos.backend_setup.origin", return_value=SimpleNamespace(hostname="vc9.test", port=443)), \
             patch("custos.backend_setup.SmartConnect") as connect, \
             patch("custos.backend_setup.Disconnect"):
            content = connect.return_value.RetrieveContent.return_value
            content.about.version = "9.1.2"
            content.about.instanceUuid = "vc9-uuid"
            content.sessionManager.currentSession.key = "sess"
            view = content.viewManager.CreateContainerView.return_value
            view.view = [orphaned_vm, template_vm, supervisor_vm, valid_vm]
            content.authorizationManager.HasPrivilegeOnEntity.return_value = [True] * 7
            report = discover("https://vc9.test", "svc", "secret", "9.x")
        self.assertEqual(report["version"], "9.1.2")
        self.assertEqual([vm["uid"] for vm in report["vms"]], ["vm-9-uuid"])
        self.assertEqual(report["vms"][0]["tools"], "UNKNOWN")
