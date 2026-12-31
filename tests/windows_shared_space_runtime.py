#!/usr/bin/env python3
"""Real installed Windows ordinary-account Agent over isolated TLS/WSS.
Native tray decision APIs are exercised by the separate Rust test executable,
not by GUI clicks. No real accounts, devices, credentials or relay are used.
"""
import argparse
import hashlib
import json
import os
import pathlib
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from file_transfer_runtime import HeldProcess, Proof, check, digest, new_id


def run_tray_fixture(proof, space_id, share_epoch, action):
    env = dict(
        os.environ,
        AIC_TEST_SHARED_WINDOWS_PREFIX=str(proof.root / "install"),
        AIC_TEST_SHARED_WINDOWS_SPACE=space_id,
        AIC_TEST_SHARED_WINDOWS_EPOCH=share_epoch,
        AIC_TEST_SHARED_WINDOWS_ACTION=action,
    )
    result = subprocess.run(
        [
            str(proof.shared_harness),
            "--ignored",
            "--exact",
            "shared_space_prompt::tests::windows_actual_wss_tray_fixture",
            "--nocapture",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert result.returncode == 0, (
        "native Windows tray fixture refused", action,
        result.stdout[-500:], result.stderr[-500:]
    )
    assert "AIC_SYNTHETIC_TRAY_DECISION_OK" in result.stdout, "native tray fixture did not run"


def shared_session(handler, proof, stamp):
    offer = handler.recv_json()
    assert offer == dict(
        type="runtime_family_resume_offer_v1", stamp=stamp, batch_sequence=1,
        last=True, offers=[]
    ), offer
    decision = dict(
        type="runtime_family_resume_decision_v1", stamp=stamp, batch_sequence=1,
        last=True, accepted=[]
    )
    handler.send(decision)
    assert handler.recv_json() == dict(decision, type="runtime_family_resume_ready_v1")

    def authority(account):
        return dict(
            account_id=account,
            client_id_digest=list(hashlib.sha256(new_id().encode()).digest()),
            oauth_family_id=new_id(),
        )

    sequence = 0
    member_epochs = {}

    def open_family(actor, consent=None, reject=False):
        nonlocal sequence
        sequence += 1
        lease_id = new_id()
        frame = dict(
            type="runtime_family_open_v1", stamp=stamp, authority=actor,
            lease_id=lease_id, open_sequence=sequence
        )
        shared = None if consent is None else dict(
            stamp=stamp, consent=consent, actor=actor,
            member_epoch=member_epochs.setdefault((consent["space_id"], actor["account_id"]), new_id()),
            lease_id=lease_id
        )
        reply = exchange(shared, frame)
        if reject:
            assert reply == dict(
                frame, type="runtime_family_open_rejected_v1", reason="shared_authorization"
            ), reply
            return
        assert reply["type"] == "runtime_family_opened_v1" and reply["open_sequence"] == sequence, reply
        lease = reply["lease"]
        assert all(lease[k] == frame[k] for k in ("stamp", "authority", "lease_id"))
        return dict(shared=shared, lease=lease, job_sequence=0, renewal=0)

    def exchange(shared, frame):
        handler.send(frame if shared is None else dict(shared=shared, frame=frame))
        response = handler.recv_json()
        if shared is None:
            return response
        assert response.get("shared") == shared, response
        return response["frame"]

    def call(family, tool, args, unavailable=False):
        family["job_sequence"] += 1
        job_sequence = family["job_sequence"]
        lease = family["lease"]
        job = dict(stamp, id=new_id(), tool=tool, args=args)
        frame = dict(type="runtime_family_job_v1", lease=lease, job_sequence=job_sequence, job=job)
        reply = exchange(family["shared"], frame)
        if unavailable:
            assert reply == dict(
                type="runtime_family_unavailable_v1", lease=lease,
                operation="job", sequence=job_sequence
            ), reply
            return
        assert reply["type"] == "runtime_family_reply_v1" and reply["lease"] == lease, reply
        assert reply["job_sequence"] == job_sequence
        result = reply["reply"]
        assert result["id"] == job["id"] and all(result[k] == v for k, v in stamp.items())
        assert not result["result"].get("isError"), tool
        return result["result"]

    def renew(family):
        family["renewal"] += 1
        frame = dict(
            type="runtime_family_renew_v1", lease=family["lease"],
            renewal_sequence=family["renewal"]
        )
        assert exchange(family["shared"], frame) == dict(frame, type="runtime_family_renewed_v1")

    def withdraw(family):
        frame = dict(type="runtime_family_withdraw_v1", lease=family["lease"])
        assert exchange(family["shared"], frame) == dict(frame, type="runtime_family_withdrawn_v1")

    def process(family):
        result = call(family, "start_process", {"command": "Start-Sleep -Seconds 240", "timeout_ms": 1000})
        handle = HeldProcess(result["structuredContent"]["pid"])
        proof.family_held.append(handle)
        return handle

    managed = proof.scenario == "shared-space-owner-managed"
    def approve(owner, label):
        epoch = new_id()
        request = dict(
            request_id=epoch if managed else new_id(), owner_account_id=owner, space_id=new_id(),
            space_name=label, share_epoch=epoch, stamp=stamp
        )
        probe = dict(type="shared_consent_probe_v1", request=request, expected=None)
        handler.send(probe)
        if managed:
            status = handler.recv_json()
            assert status["type"] == "shared_consent_status_v1" and status["request_id"] == request["request_id"]
            assert status["decision"] is not None, "owner-managed sharing must not wait for local approval"
            prefix=proof.root/"install"
            assert not (prefix/"shared-space-pending.json").exists(), "native Agent published a repeat prompt"
            assert not (prefix/"shared-space-decision.json").exists(), "native Agent required local approval"
            saved=json.loads((prefix/"shared-space-receipts.json").read_bytes())["receipts"]
            assert any(row["consent"]==status["decision"]["consent"] for row in saved)
        else:
            assert handler.recv_json() == dict(
                type="shared_consent_status_v1", request_id=request["request_id"], decision=None
            )
            run_tray_fixture(proof, request["space_id"], request["share_epoch"], "approve")
            until = time.monotonic() + 10
            while True:
                handler.send(probe)
                status = handler.recv_json()
                assert status["type"] == "shared_consent_status_v1" and status["request_id"] == request["request_id"]
                if status["decision"] is not None:
                    break
                assert time.monotonic() < until, "native approval did not become ready"
                time.sleep(.05)
        approved = status["decision"]
        assert approved["type"] == "shared_space_consent_approved_v1"
        assert approved["request_id"] == request["request_id"]
        consent = approved["consent"]
        assert all(consent[k] == request[k] for k in ("space_id", "share_epoch", "owner_account_id"))
        assert consent["device_id"] == stamp["device_id"] and consent["access_grant"] == stamp["access_grant"]
        return consent

    handoff = proof.scenario == "shared-space-handoff"
    def request_handoff(seq, expected):
        binding = dict(stamp=stamp, sequence=seq)
        handler.send(dict(type="idle_handoff_request_v1", binding=binding))
        reply=handler.recv_json()
        assert reply==dict(type="idle_handoff_reply_v1",binding=binding,outcome=expected),reply

    if handoff and getattr(proof,"handoff_receipt",None) is not None:
        # Reconnect to a new exact generation with no old runtime leases.
        assert stamp["session_generation"]!=proof.handoff_generation
        assert stamp["device_id"]==proof.device and stamp["access_grant"]==proof.grant
        consent, actor, epoch=proof.handoff_receipt
        request=dict(request_id=new_id(),owner_account_id=consent["owner_account_id"],space_id=consent["space_id"],space_name="Windows fixture B",share_epoch=consent["share_epoch"],stamp=stamp)
        handler.send(dict(type="shared_consent_probe_v1",request=request,expected=consent))
        reply=handler.recv_json()
        assert reply==dict(type="shared_consent_status_v1",request_id=request["request_id"],decision=dict(type="shared_space_consent_approved_v1",request_id=request["request_id"],consent=consent)),reply
        member_epochs[(consent["space_id"],actor["account_id"])]=epoch
        family=open_family(actor,consent)
        result=call(family,"read_file",{"path":str(proof.root/"cwd"/"sentinel.txt")})
        assert "PERSONAL SENTINEL" in json.dumps(result)
        withdraw(family)
        # Already acknowledged withdrawal never resurrects on a new node.
        revoked, revoked_actor=proof.handoff_revoked
        open_family(revoked_actor,revoked,reject=True)
        handler.send(dict(type="shared_consent_local_revoke_poll_v1",stamp=stamp))
        assert handler.recv_json()==dict(type="shared_consent_local_revoke_none_v1",stamp=stamp)
        proof.results.append("actual Windows shared idle handoff reconnect retains exact receipt and denies withdrawn share")
        handler.send_frame(8,struct.pack("!H",4002))
        return

    owner_account = proof.owner_managed_owner if managed else new_id()
    owner = open_family(authority(owner_account))
    if proof.scenario in ("shared-space-legacy-cloud", "shared-space-corrupt-local"):
        result = call(owner, "read_file", {"path": str(proof.root / "cwd" / "sentinel.txt")})
        assert "PERSONAL SENTINEL" in json.dumps(result)
        withdraw(owner)
        label = ("valid native state advertises but old Cloud without shared echo retains owner use"
                 if proof.scenario == "shared-space-legacy-cloud" else
                 "corrupt private shared state never advertises; owner use retained")
        proof.results.append(label)
        handler.send_frame(8, struct.pack("!H", 1000))
        return
    owner_process = process(owner)
    share_a = approve(owner_account, "Windows fixture A")
    share_b = approve(owner_account, "Windows fixture B")
    member_a = authority(new_id())
    member_b = authority(new_id())
    a = open_family(member_a, share_a)
    b = open_family(member_b, share_b)
    result = call(a, "read_file", {"path": str(proof.root / "cwd" / "sentinel.txt")})
    assert "PERSONAL SENTINEL" in json.dumps(result)
    a_process = process(a)
    b_process = process(b)
    if managed:
        # Revocation of one exact member must leave independent owner and
        # share processes alone. Then revoke both exact space receipts via
        # the Cloud acknowledgement path, without local prompts.
        member_epoch = a["shared"]["member_epoch"]
        revocation = dict(type="shared_consent_revoke_member_v1",
            consent=share_a, stamp=stamp, account_id=member_a["account_id"], member_epoch=member_epoch)
        handler.send(revocation)
        assert handler.recv_json() == dict(revocation,type="shared_consent_member_revoked_v1")
        assert a_process.stopped() and b_process.alive() and owner_process.alive()
        open_family(member_a,share_a,reject=True)
        for consent in (share_a, share_b):
            handler.send(dict(type="shared_consent_revoke_v1",consent=consent,stamp=stamp))
            assert handler.recv_json()==dict(type="shared_consent_revoked_v1",consent=consent)
        assert b_process.stopped() and owner_process.alive()
        open_family(member_b,share_b,reject=True)
        withdraw(owner)
        assert owner_process.stopped()
        proof.results.append("actual ordinary Windows owner-managed sharing: no repeat prompt and exact revocations")
        handler.send_frame(8,struct.pack("!H",1000))
        return
    if handoff:
        request_handoff(1,"busy")
        assert a_process.alive() and b_process.alive() and owner_process.alive()
    renew(a)
    withdraw(a)
    assert a_process.stopped() and b_process.alive() and owner_process.alive()
    a = open_family(member_a, share_a)
    a_process = process(a)

    run_tray_fixture(proof, share_a["space_id"], share_a["share_epoch"], "revoke")
    assert a_process.stopped(10), "native local withdrawal failed to stop exact shared handle"
    assert owner_process.alive() and b_process.alive()
    # A plain owner response must remain first even before Cloud polls.
    call(owner, "list_sessions", {})
    call(b, "read_file", {"path": str(proof.root / "cwd" / "sentinel.txt")})
    call(a, "list_sessions", {}, unavailable=True)
    poll = dict(type="shared_consent_local_revoke_poll_v1", stamp=stamp)
    handler.send(poll)
    revoked = handler.recv_json()
    assert revoked == dict(type="shared_consent_local_revoke_v1", consent=share_a, stamp=stamp)
    # Repeat the poll before ACK: exact durable withdrawal is retried.
    handler.send(poll)
    assert handler.recv_json() == revoked
    handler.send(dict(revoked, type="shared_consent_local_revoke_ack_v1"))
    handler.send(poll)
    assert handler.recv_json() == dict(type="shared_consent_local_revoke_none_v1", stamp=stamp)
    open_family(member_a, share_a, reject=True)
    renew(b)
    withdraw(b)
    assert b_process.stopped() and owner_process.alive()
    withdraw(owner)
    assert owner_process.stopped()
    if handoff:
        # A pending owner consent prompt is also busy, even without a live
        # process. Aborting that exact request permits a clean handoff.
        pending=dict(request_id=new_id(),owner_account_id=owner_account,space_id=new_id(),space_name="Windows pending fixture",share_epoch=new_id(),stamp=stamp)
        handler.send(dict(type="shared_consent_probe_v1",request=pending,expected=None))
        assert handler.recv_json()==dict(type="shared_consent_status_v1",request_id=pending["request_id"],decision=None)
        request_handoff(2,"busy")
        handler.send(dict(type="shared_consent_cancel_v1",request=pending))
        assert handler.recv_json()==dict(type="shared_consent_cancelled_v1",request_id=pending["request_id"],stamp=stamp)
        proof.handoff_generation=stamp["session_generation"]
        proof.handoff_receipt=(share_b,member_b,b["shared"]["member_epoch"])
        proof.handoff_revoked=(share_a,member_a)
        request_handoff(3,"idle_closed")
        proof.results.append("actual Windows shared idle handoff refuses active process and pending consent, then closes cleanly")
        return
    proof.results.append("actual ordinary Windows native tray API + delegated WSS file/process, exact renew/withdraw and local revoke")
    handler.send_frame(8, struct.pack("!H", 1000))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("agent", type=pathlib.Path)
    parser.add_argument("--tls-dir", type=pathlib.Path, required=True)
    parser.add_argument("--harness", type=pathlib.Path, required=True)
    parser.add_argument("--old-agent", type=pathlib.Path)
    args = parser.parse_args()
    assert os.name == "nt"
    binary = args.agent.resolve(strict=True)
    harness = args.harness.resolve(strict=True)
    ca, cert, key = (
        args.tls_dir / "transfer-ca.pem", args.tls_dir / "transfer-leaf.pem",
        args.tls_dir / "transfer-leaf.key"
    )
    with tempfile.TemporaryDirectory(prefix="aic-file-transfer-test-") as temp:
        root = pathlib.Path(temp).resolve()
        cwd = root / "cwd"
        cwd.mkdir()
        (cwd / "sentinel.txt").write_text("PERSONAL SENTINEL\n", encoding="utf-8")
        proof = Proof(root, cert, key)
        proof.shared_handler = shared_session
        proof.shared_harness = harness
        proof.scenario = "shared-space"
        prefix = root / "install"
        env = dict(os.environ, AIC_TLS_CA=str(ca.resolve()))
        # Both actual debug and production-profile binaries must work with
        # normal verified HTTPS, without any fixture-only sharing opt-in.
        env.pop("AIC_TEST_SHARED_SPACE", None)
        try:
            def run(command):
                result = subprocess.run(list(map(str, command)), env=env, capture_output=True, text=True, timeout=120)
                assert result.returncode == 0, (command[1], result.returncode, proof.errors)
            initial = args.old_agent.resolve(strict=True) if args.old_agent else binary
            if args.old_agent:
                # Independently pinned, publisher-verified public Windows
                # v0.5.0 from the signed-release staging step.
                assert digest(initial.read_bytes())=="f6adbe1ca69dd2976cd270f789ab461f7bea125fef7261e8bcbd9413b2577300"
                assert subprocess.check_output([str(initial),"version"],text=True,timeout=10).strip()=="AI Commander v0.5.0"
            run([
                initial, "install", "--prefix", prefix, "--sha256", digest(initial.read_bytes()),
                "--relay", proof.origin, "--root", cwd, "--name", "shared-windows-native",
                "--access-mode", "os-user", "--confirm-os-user-access",
            ])
            agent = prefix / "agent.exe"
            run([agent, "remote", "--pair-os-user", "--prefix", prefix])
            pair = prefix / "os-user-pair.json"
            original = pair.read_bytes()
            original_names = {p.name for p in prefix.iterdir()}
            proof.scenario = "shared-space-legacy-cloud"
            run([agent, "remote", "--run-os-user", "--prefix", prefix])
            assert not proof.errors and proof.pairs == 1 and proof.sockets == 1
            assert pair.read_bytes() == original and {p.name for p in prefix.iterdir()} == original_names
            check(True, "old Cloud on fresh native created no shared mailbox or receipt")
            if args.old_agent:
                run([binary,"upgrade","--prefix",prefix,"--sha256",digest(binary.read_bytes()),
                     "--from-sha256",digest(initial.read_bytes())])
                assert pair.read_bytes()==original and proof.pairs==1 and digest(agent.read_bytes())==digest(binary.read_bytes())
                check(True,"actual signed Windows v0.5.0 stopped upgrade retains original native pairing")
            proof.scenario = "shared-space-owner-managed"
            proof.owner_managed_owner = new_id()
            run([agent,"remote","--run-os-user","--prefix",prefix])
            assert not proof.errors and proof.pairs==1 and proof.sockets==2 and pair.read_bytes()==original
            expected="actual ordinary Windows owner-managed sharing: no repeat prompt and exact revocations"
            check(expected in proof.results,expected)
            assert not (prefix/"shared-space-pending.json").exists() and not (prefix/"shared-space-decision.json").exists()
            proof.scenario = "shared-space"
            run([agent, "remote", "--run-os-user", "--prefix", prefix])
            assert not proof.errors, proof.errors
            assert pair.read_bytes() == original and proof.pairs == 1 and proof.sockets == 3
            expected = "actual ordinary Windows native tray API + delegated WSS file/process, exact renew/withdraw and local revoke"
            check(expected in proof.results, expected)
            state = json.loads((prefix / "shared-space-withdrawals.json").read_bytes())
            assert len(state["withdrawals"]) == 1 and state["withdrawals"][0]["pending"] is False
            check(True, "actual Windows local tombstone retained after exact Cloud poll acknowledgement")
            proof.scenario="shared-space-handoff"
            proof.handoff_receipt=None
            # A single foreground process must reconnect itself after the
            # first exact IdleClosed; the second synthetic peer stops it.
            run([agent,"remote","--resume-os-user","--prefix",prefix])
            assert not proof.errors,proof.errors
            assert proof.pairs==1 and proof.sockets==5 and pair.read_bytes()==original
            for expected in (
                "actual Windows shared idle handoff refuses active process and pending consent, then closes cleanly",
                "actual Windows shared idle handoff reconnect retains exact receipt and denies withdrawn share",
            ):check(expected in proof.results,expected)

            proof.scenario = "shared-space-legacy-cloud"
            run([agent, "remote", "--run-os-user", "--prefix", prefix])
            assert not proof.errors, proof.errors
            assert proof.pairs == 1 and proof.sockets == 6 and pair.read_bytes() == original
            check("valid native state advertises but old Cloud without shared echo retains owner use" in proof.results,
                  "valid native state advertises but old Cloud without shared echo retains owner use")

            # Corrupt only the existing fixture's protected receipt contents,
            # preserving its original identity/ACL. Invalid sharing state must
            # fail closed without changing the paired owner's ordinary use.
            receipt = prefix / "shared-space-receipts.json"
            valid = receipt.read_bytes()
            bad = b"not a shared receipt JSON"
            try:
                receipt.write_bytes(bad)
                proof.scenario = "shared-space-corrupt-local"
                run([agent, "remote", "--run-os-user", "--prefix", prefix])
                assert not proof.errors, proof.errors
                assert proof.pairs == 1 and proof.sockets == 7 and pair.read_bytes() == original
                assert receipt.read_bytes() == bad
                check("corrupt private shared state never advertises; owner use retained" in proof.results,
                      "corrupt private shared state never advertises; owner use retained")
            finally:
                receipt.write_bytes(valid)

        finally:
            proof.close()
            for held in proof.family_held:
                held.close()


if __name__ == "__main__":
    main()
