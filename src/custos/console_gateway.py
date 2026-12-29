"""Same-origin WebSocket broker: opaque Custos session in, provider ticket stays here."""
import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import logging
import os
import ssl

from sqlalchemy import delete, select, text, update
from sqlalchemy.orm import Session
from custos.audit import record
from custos.authorization import permitted
from custos.backend_health import available
from custos.backend_setup import SetupError, tls_context
from custos.console_tickets import acquire
from custos.database import AuthSession, BackendConfig, ConsoleSession, Operation, RemoteSystem, VM, VMOperationLock

logger = logging.getLogger("custos.console")
ALLOWED_SUBPROTOCOLS = frozenset({"binary", "base64", "uint8utf8", "vmware-vvc"})


def future(value):
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value > datetime.now(timezone.utc)


def verify_thumbprint(peer_der, expected):
    """Constant-time verification of a peer DER certificate against vCenter's sslThumbprint."""
    if not peer_der or not expected:
        return False
    normalized = expected.replace(":", "").replace(" ", "").lower()
    if len(normalized) == 40:
        actual = hashlib.sha1(peer_der).hexdigest()
    elif len(normalized) == 64:
        actual = hashlib.sha256(peer_der).hexdigest()
    else:
        return False
    return hmac.compare_digest(actual, normalized)


def console_tls_context(remote, config, ticket):
    """Build upstream TLS context and report whether post-handshake thumbprint pinning is required."""
    mode = os.environ.get("CUSTOS_CONSOLE_TLS_MODE", "thumbprint").strip().lower()
    if mode not in {"thumbprint", "strict", "insecure"}:
        raise SetupError("Invalid CUSTOS_CONSOLE_TLS_MODE; use thumbprint, strict, or insecure")
    if mode == "insecure":
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context, None
    ca_bundle = os.environ.get("CUSTOS_CONSOLE_CA_BUNDLE")
    if remote.provider == "vcenter" and mode == "thumbprint" and not ca_bundle and ticket.get("thumbprint"):
        # Pin directly to the ESXi host certificate thumbprint returned by the trusted vCenter session.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context, ticket["thumbprint"]
    context = tls_context()
    if ca_bundle:
        context.load_verify_locations(cafile=ca_bundle)
    # Nutanix console shares the configured Prism endpoint's trust.
    if remote.provider == "nutanix" and config.trusted_pem:
        context = tls_context(config.trusted_pem)
    return context, None


def _peer_cert_der(upstream):
    transport = getattr(upstream, "transport", None)
    if transport is None:
        return None
    ssl_object = transport.get_extra_info("ssl_object")
    if ssl_object is None:
        return None
    return ssl_object.getpeercert(binary_form=True)


def authorized(db, console):
    auth = db.get(AuthSession, console.login_id)
    vm = db.get(VM, console.vm_id)
    lock = db.get(VMOperationLock, console.vm_id)
    return bool(auth and not auth.revoked and auth.principal_id == console.actor_id and future(auth.expires_at)
        and vm and lock and lock.operation_id == console.operation_id and available(db, vm.remote_system_id)
        and permitted(db, console.actor_id, vm.id, "view", inventory_max_age=None)
        and permitted(db, console.actor_id, vm.id, "console", inventory_max_age=None))


def claim(engine, identifier, actor_id, login_id):
    with Session(engine, expire_on_commit=False) as db, db.begin():
        console = db.get(ConsoleSession, identifier)
        if not console or console.actor_id != actor_id or console.login_id != login_id or not future(console.expires_at) or not authorized(db, console):
            raise SetupError("Console authorization denied or expired")
        now = datetime.now(timezone.utc)
        count = db.execute(update(ConsoleSession).where(ConsoleSession.id == identifier, ConsoleSession.state == "issued")
            .values(state="connected", expires_at=now + timedelta(minutes=10), heartbeat_at=now)).rowcount
        if not count:
            raise SetupError("Console authorization has already been consumed")
        op = db.get(Operation, console.operation_id)
        op.status = "console_active"
        vm = db.get(VM, console.vm_id)
        remote = db.get(RemoteSystem, vm.remote_system_id)
        config = db.get(BackendConfig, remote.id)
        if not config or vm.provider_uid not in config.scope["vm_uids"]:
            raise SetupError("Console VM is outside registered scope")
        record(db, "console.connect", "started", actor_id=actor_id, target=vm.id, correlation_id=op.id)
        return remote, config, vm, op.id


def close_session(engine, identifier, outcome, detail=""):
    with Session(engine) as db, db.begin():
        console = db.get(ConsoleSession, identifier)
        if not console or console.state == "closed":
            return
        console.state = "closed"
        op = db.get(Operation, console.operation_id)
        op.status = "console_closed"
        db.execute(delete(VMOperationLock).where(VMOperationLock.operation_id == op.id))
        record(db, "console.close", outcome, actor_id=console.actor_id, target=console.vm_id,
               correlation_id=op.id, detail=detail)


def heartbeat(engine, identifier):
    with Session(engine) as db, db.begin():
        console = db.get(ConsoleSession, identifier)
        if not console or console.state != "connected" or not future(console.expires_at) or not authorized(db, console):
            return False
        console.heartbeat_at = datetime.now(timezone.utc)
        return True


def cleanup(engine):
    with Session(engine) as db:
        sessions = list(db.scalars(select(ConsoleSession).where(ConsoleSession.state != "closed")))
        identifiers = [row.id for row in sessions if not future(row.expires_at) or
            (row.state == "connected" and not future((row.heartbeat_at.replace(tzinfo=timezone.utc) if row.heartbeat_at.tzinfo is None else row.heartbeat_at) + timedelta(seconds=60)))]
    for identifier in identifiers:
        close_session(engine, identifier, "expired")


def check_readiness(engine):
    """Verify inventory DB and attached RBAC reader DB are reachable."""
    with engine.connect() as conn:
        conn.execute(text("SELECT 1"))
    store = getattr(engine, "custos_rbac_store", None)
    if store is not None:
        with store.reader.connect() as conn:
            conn.execute(text("SELECT 1"))


def _sanitized_error(stage, exc):
    """Convert any console broker exception into a safe operator/user message without secrets."""
    if isinstance(exc, SetupError):
        return str(exc)
    if isinstance(exc, ssl.SSLError):
        return "Hypervisor TLS certificate verification failed; configure CA bundle or CUSTOS_CONSOLE_TLS_MODE=thumbprint"
    if isinstance(exc, (OSError, TimeoutError, asyncio.TimeoutError)):
        return "Unable to reach hypervisor console endpoint (check network/firewall)"
    if stage == "session":
        return "Invalid or expired login session cookie"
    return f"Console {stage} failed ({type(exc).__name__})"


def create_gateway():
    from starlette.applications import Starlette
    from starlette.middleware.wsgi import WSGIMiddleware
    from starlette.responses import JSONResponse
    from starlette.routing import Mount, Route, WebSocketRoute
    from websockets.asyncio.client import connect
    from web.app import create_app
    flask_app = create_app()
    engine = flask_app.extensions["custos_engine"]
    expected_origin = os.environ.get("CUSTOS_PUBLIC_ORIGIN", "").rstrip("/")
    if not expected_origin.startswith("https://"):
        raise ValueError("Configure CUSTOS_PUBLIC_ORIGIN as the public HTTPS origin")
    class DirectConnect(connect):
        def process_redirect(self, exc):
            return exc  # Never forward a ticket/cookie to a redirected destination.
    transport_log = logging.getLogger("custos.console.transport")
    transport_log.disabled = True  # Protocol debug logs can contain tickets or typed credentials.

    async def healthz(_request):
        return JSONResponse({"status": "ok"}, status_code=200)

    async def readyz(_request):
        try:
            await asyncio.to_thread(check_readiness, engine)
            return JSONResponse({"status": "ready"}, status_code=200)
        except Exception:
            return JSONResponse({"status": "unavailable"}, status_code=503)

    async def console_socket(websocket):
        identifier = websocket.path_params["identifier"]
        claimed = False
        accepted = False
        outcome = "closed"
        detail = ""
        actor_id = None
        stage = "origin"
        try:
            if websocket.headers.get("origin", "").rstrip("/") != expected_origin:
                raise SetupError("Invalid console origin")
            stage = "session"
            serializer = flask_app.session_interface.get_signing_serializer(flask_app)
            cookie = websocket.cookies.get(flask_app.config["SESSION_COOKIE_NAME"], "")
            identity = serializer.loads(cookie, max_age=900)
            actor_id = identity.get("principal_id")
            stage = "claim"
            remote, config, vm, op_id = await asyncio.to_thread(claim, engine, identifier,
                identity.get("principal_id"), identity.get("login_id"))
            claimed = True
            stage = "ticket"
            ticket = await asyncio.to_thread(acquire, remote, config, vm, op_id)
            stage = "tls"
            context, expected_thumbprint = console_tls_context(remote, config, ticket)
            protocols = [value for value in websocket.scope.get("subprotocols", []) if value in ALLOWED_SUBPROTOCOLS]
            stage = "upstream"
            async with DirectConnect(ticket["url"], ssl=context, additional_headers=ticket["headers"],
                    proxy=None, logger=transport_log, subprotocols=protocols or None,
                    open_timeout=15, max_size=16*1024*1024, compression=None) as upstream:
                if expected_thumbprint and not verify_thumbprint(_peer_cert_der(upstream), expected_thumbprint):
                    raise SetupError("ESXi console certificate thumbprint did not match vCenter ticket")
                if not await asyncio.to_thread(heartbeat, engine, identifier):
                    raise SetupError("Console access expired during connection establishment")
                await websocket.accept(subprotocol=upstream.subprotocol)
                accepted = True
                stage = "relay"
                async def browser_to_provider():
                    while True:
                        message = await websocket.receive()
                        if message["type"] == "websocket.disconnect":
                            return
                        await upstream.send(message.get("bytes") if message.get("bytes") is not None else message["text"])
                async def provider_to_browser():
                    async for message in upstream:
                        if isinstance(message, bytes):
                            await websocket.send_bytes(message)
                        else:
                            await websocket.send_text(message)
                async def watch_access():
                    nonlocal outcome
                    while True:
                        await asyncio.sleep(5)
                        if not await asyncio.to_thread(heartbeat, engine, identifier):
                            outcome = "revoked_or_expired"
                            return
                tasks = [asyncio.create_task(function()) for function in [browser_to_provider, provider_to_browser, watch_access]]
                try:
                    done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                    for task in done:
                        if not task.cancelled() and task.exception():
                            outcome = "failed"
                            detail = _sanitized_error("relay", task.exception())
                finally:
                    for task in tasks:
                        task.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)
        except Exception as exc:
            outcome = "failed"  # Never log provider URLs, tickets, cookies or raw handshake exceptions.
            detail = _sanitized_error(stage, exc)
            logger.warning("Console session %s failed at stage=%s: %s", identifier, stage, detail)
            if not claimed:
                with Session(engine) as db, db.begin():
                    record(db, "console.connect", "denied", target=identifier, actor_id=actor_id, detail=detail)
        finally:
            try:
                if accepted:
                    await websocket.close(code=1011 if outcome == "failed" else 1000, reason=detail[:120] if detail else "")
                else:
                    await websocket.close(code=1008 if not claimed else 1011, reason=detail[:120] if detail else "")
            except Exception:
                pass
            if claimed:
                await asyncio.to_thread(close_session, engine, identifier, outcome, detail)

    return Starlette(routes=[Route("/healthz", healthz, methods=["GET"]),
                             Route("/readyz", readyz, methods=["GET"]),
                             WebSocketRoute("/console/ws/{identifier}", console_socket),
                             Mount("/", app=WSGIMiddleware(flask_app))])
