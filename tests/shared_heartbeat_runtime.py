#!/usr/bin/env python3
"""Real Linux Agent, verified synthetic loopback TLS relay. Long native
OpenRead uses existing debug-only real-byte SHA pacing. Never real accounts,
external servers, production credentials or changed heartbeat limits."""
import argparse
import hashlib
import json
import os
import pathlib
import pty
import select
import ssl
import subprocess
import tempfile
import time
import uuid

from file_transfer_runtime import Proof, check, digest, new_id, tls


def sequence(n):
    return str(uuid.UUID(int=n))


def context(stamp, transfer, request):
    return dict(stamp, transfer_id=sequence(transfer), request_id=sequence(request))


def operation(ctx, kind, **fields):
    return dict(type="file_transfer_request_v1", context=ctx, operation=dict(kind=kind, **fields))


def approve(handler, proof, stamp):
    epoch = new_id()
    request = dict(
        request_id=epoch, owner_account_id=new_id(), space_id=new_id(),
        space_name="Synthetic heartbeat receipt", share_epoch=epoch, stamp=stamp,
    )
    probe = dict(type="shared_consent_probe_v1", request=request, expected=None)
    handler.send(probe)
    assert handler.recv_json() == dict(type="shared_consent_status_v1", request_id=epoch, decision=None)
    prefix = proof.root / "install"
    pending = json.loads((prefix / "shared-space-pending.json").read_text())["request"]
    assert pending == request
    master, slave = pty.openpty()
    child = subprocess.Popen(
        [str(prefix / "agent"), "share"], stdin=slave, stdout=slave,
        stderr=slave, env=proof.heartbeat_env, close_fds=True,
    )
    os.close(slave)
    try:
        raw, deadline = b"", time.monotonic() + 8
        while b"Type yes" not in raw:
            ready, _, _ = select.select([master], [], [], max(0, deadline - time.monotonic()))
            assert ready and child.poll() is None
            raw += os.read(master, 4096)
            assert len(raw) < 16000
        assert ("Space ID: " + request["space_id"]).encode() in raw
        os.write(master, b"yes\n")
        assert child.wait(timeout=8) == 0
    finally:
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=5)
        os.close(master)
    until = time.monotonic() + 8
    while True:
        handler.send(probe)
        status = handler.recv_json()
        assert status["type"] == "shared_consent_status_v1" and status["request_id"] == epoch
        if status["decision"] is not None:
            break
        assert time.monotonic() < until
        time.sleep(.05)
    decision = status["decision"]
    assert decision["type"] == "shared_space_consent_approved_v1"
    consent = decision["consent"]
    assert all(consent[k] == request[k] for k in ("owner_account_id", "space_id", "share_epoch"))
    assert consent["device_id"] == stamp["device_id"] and consent["access_grant"] == stamp["access_grant"]
    return consent


def shared_packet(binding, request):
    return dict(type="shared_transfer_request_v1", binding=binding, request=request)


def close_clean(handler):
    handler.send_frame(8, b"\x03\xe8")


def shared_heartbeat_session(handler, proof, stamp):
    offer = handler.recv_json()
    assert offer == dict(type="runtime_family_resume_offer_v1", stamp=stamp, batch_sequence=1, last=True, offers=[])
    decision = dict(type="runtime_family_resume_decision_v1", stamp=stamp, batch_sequence=1, last=True, accepted=[])
    handler.send(decision)
    assert handler.recv_json() == dict(decision, type="runtime_family_resume_ready_v1")
    mode = proof.heartbeat_case
    total = len(proof.data)
    ctx = context(stamp, 1, 1)
    binding = revoke = None
    if mode == "revoke":
        consent = approve(handler, proof, stamp)
        actor = dict(
            account_id=new_id(),
            client_id_digest=list(hashlib.sha256(b"synthetic heartbeat member").digest()),
            oauth_family_id=new_id(),
        )
        binding = dict(
            stamp=stamp, consent=consent, actor=actor, member_epoch=new_id(),
            transfer_id=ctx["transfer_id"], role="source", binding_id=new_id(),
        )
        revoke = dict(type="shared_consent_revoke_member_v1", consent=consent, stamp=stamp,
                      account_id=actor["account_id"], member_epoch=binding["member_epoch"])
        handler.send(shared_packet(binding, operation(ctx, "open_read", path=str(proof.path))))
    else:
        handler.send(operation(ctx, "open_read", path=str(proof.path)))
    started = time.monotonic()
    last_progress = 0
    last_ping = started - 10
    pongs = 0
    pending_ping = None
    revoked_at = None
    response = None
    revoke_ack = False
    while True:
        now = time.monotonic()
        if mode == "healthy" and pending_ping is None and now - last_ping >= 3:
            pending_ping = b"aic-native-heartbeat-" + str(pongs + 1).encode()
            handler.send_frame(9, pending_ping)
            last_ping = now
        try:
            opcode, payload = handler.recv()
        except (ConnectionResetError, BrokenPipeError, ssl.SSLEOFError):
            opcode, payload = None, None
        elapsed = time.monotonic() - started
        if opcode is None or opcode == 8:
            assert mode == "silent", "authenticated session disconnected unexpectedly"
            assert response is None and last_progress > 0, "silent worker completed or never ran"
            assert 23 <= elapsed < 32, ("heartbeat deadline did not cancel worker", elapsed)
            proof.results.append(f"silent actual hash cancelled at original heartbeat deadline ({elapsed:.2f}s)")
            return
        if opcode == 10:
            assert mode == "healthy" and payload == pending_ping, "unexpected Pong"
            pongs += 1
            pending_ping = None
            continue
        assert opcode == 1
        frame = json.loads(payload)
        if mode == "revoke":
            if frame["type"] == "shared_transfer_progress_v1":
                assert frame["binding"] == binding
                progress = frame["progress"]
                assert progress["context"] == ctx and progress["total_bytes"] == total
                assert last_progress < progress["processed_bytes"] <= total
                last_progress = progress["processed_bytes"]
                if revoked_at is None:
                    handler.send(revoke)
                    revoked_at = time.monotonic()
                continue
            if frame["type"] == "shared_transfer_response_v1":
                assert frame["binding"] == binding and frame["response"]["context"] == ctx
                response = frame["response"]["result"]
                assert response["kind"] == "error", "revoked member opened a source"
            elif frame == dict(revoke, type="shared_consent_member_revoked_v1"):
                revoke_ack = True
            else:
                raise AssertionError("unexpected native delegated control")
            if response is not None and revoke_ack:
                assert revoked_at is not None and time.monotonic() - revoked_at < 8
                break
        else:
            if frame["type"] == "file_transfer_progress_v2":
                assert frame["context"] == ctx and frame["total_bytes"] == total
                assert last_progress < frame["processed_bytes"] <= total
                last_progress = frame["processed_bytes"]
                continue
            assert frame["type"] == "file_transfer_response_v1" and frame["context"] == ctx
            response = frame["result"]
            assert mode == "healthy", "silent relay was permitted to complete long hash"
            assert response["kind"] == "opened" and response["size"] == total
            assert response["sha256"] == digest(proof.data) and elapsed >= 34 and pongs >= 4
            break
    if mode == "healthy":
        # Old implementation returns from a 36s worker with the outer 25s
        # deadline stale. Give it time to incorrectly disconnect before the
        # exact next request, rather than racing the next request/Pong.
        if pending_ping is not None:
            assert handler.recv() == (10, pending_ping)
        time.sleep(1)
        cancel = context(stamp, 1, 2)
        handler.send(operation(cancel, "cancel"))
        result = handler.recv_json()
        assert result["context"] == cancel and result["result"]["kind"] == "cancelled"
        proof.results.append(f"legal heartbeats retained exact WSS after actual {elapsed:.2f}s hash ({pongs} Pongs)")
    else:
        later = context(stamp, 2, 2)
        later_binding = dict(binding, transfer_id=later["transfer_id"], binding_id=new_id())
        handler.send(shared_packet(later_binding, operation(later, "open_read", path=str(proof.path))))
        reply = handler.recv_json()
        assert reply["type"] == "shared_transfer_response_v1" and reply["binding"] == later_binding
        assert reply["response"]["context"] == later and reply["response"]["result"]["kind"] == "error"
        # Revocation is exact to the member epoch; the physical owner remains
        # on this same authenticated native generation.
        tiny = proof.root / "cwd" / "owner-after-revoke.txt"
        tiny.write_bytes(b"synthetic owner")
        owned = context(stamp, 3, 3)
        handler.send(operation(owned, "open_read", path=str(tiny)))
        opened = handler.recv_json()
        assert opened["context"] == owned and opened["result"]["kind"] == "opened"
        assert opened["result"]["sha256"] == digest(tiny.read_bytes())
        cancel = context(stamp, 3, 4)
        handler.send(operation(cancel, "cancel"))
        assert handler.recv_json()["result"]["kind"] == "cancelled"
        proof.results.append("exact shared member revocation cancelled long worker and preserved owner WSS")
    close_clean(handler)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("agent", type=pathlib.Path)
    args = parser.parse_args()
    assert os.name == "posix" and os.geteuid() != 0
    binary = args.agent.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="aic-shared-heartbeat-") as temp:
        root = pathlib.Path(temp).resolve()
        cwd = root / "cwd"
        cwd.mkdir(mode=0o700)
        ca, cert, key = tls(root / "tls")
        proof = Proof(root, cert, key)
        proof.shared_handler = shared_heartbeat_session
        proof.scenario = "shared-heartbeat"
        prefix = root / "install"
        env = {k: v for k, v in os.environ.items() if not k.startswith("AIC_")}
        env.update(AIC_TLS_CA=str(ca.resolve()), AIC_TEST_FAMILY_SLOW_HASH="1",
                   AIC_TEST_SHARED_CLUSTER_TRACE="1", LC_ALL="C", LANG="C")
        proof.heartbeat_env = env
        try:
            def run(command, success=True):
                result = subprocess.run(list(map(str, command)), env=env, capture_output=True, text=True, timeout=75)
                assert (result.returncode == 0) == success, (command[1], result.returncode, result.stderr[-400:])
                return result
            run([binary, "install", "--prefix", prefix, "--sha256", digest(binary.read_bytes()),
                 "--relay", proof.origin, "--root", cwd, "--name", "synthetic-heartbeat",
                 "--access-mode", "os-user", "--confirm-os-user-access"])
            agent = prefix / "agent"
            run([agent, "remote", "--pair-os-user", "--prefix", prefix])
            pair = prefix / "os-user-pair.json"
            original = pair.read_bytes()
            for index, case in enumerate(("healthy", "silent", "revoke"), 1):
                proof.heartbeat_case = case
                result = run([agent, "remote", "--run-os-user", "--prefix", prefix], success=case != "silent")
                assert not proof.errors, proof.errors
                assert proof.sockets == index and proof.pairs == 1 and pair.read_bytes() == original
                if case == "silent":
                    assert "native transfer heartbeat deadline" in result.stderr
                assert len(proof.results) == 1
                check(True, proof.results.pop(0))
        finally:
            proof.close()
    print("PASS exact native shared-capable heartbeat deadline real TLS fixture", flush=True)


if __name__ == "__main__":
    main()
