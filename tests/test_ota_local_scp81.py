# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.

"""Local OTA platform, SCP81: the Remote Administration Server of GP Amendment B v1.2.

The card side here is a client written for the test with Python's ssl
(``set_psk_client_callback``) and raw HTTP/1.1 text, holding the server to
clauses 3.3 to 3.5; the last test runs the SCP81 agent of an external card OS
against the server when ``CARD_OS_SCP81_PROBE`` names that project's probe
executable.
"""

from __future__ import annotations

import os
import socket
import ssl
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from ota_local_support import EID, ICCID  # noqa: E402

from SCP80.ota_local import scp81  # noqa: E402
from SCP80.ota_local.service import OtaPlatform  # noqa: E402
from SCP80.ota_local.store import STATE_CREATED, STATE_DONE, STATE_ERROR, OtaStore  # noqa: E402

pytestmark = pytest.mark.skipif(not scp81.psk_supported(), reason="this Python's ssl has no PSK (3.13 or later)")

# PE-SecurityDomain-MNO-SD-5 of the TCA test specification v3.4 clause 6.14.10.5: a published test key.
PSK = bytes.fromhex("F0C0FAAC0EF1364A3E5EB4229CF797A3752CD0C8277844576B3E05D505A03F21")
IDENTITY = "PSKID1"
AGENT = f"//se-id/eid/{EID};//aa-id/aid/A000000559/1010FFFFFFFF8900000100"
GET_DATA_66 = "80CA006600"
SELECT_MF = "00A4000C023F00"
RFM_AID = "A0000000871002FF33FF018900000100"


@pytest.fixture
def platform(tmp_path: Path) -> OtaPlatform:
    platform = OtaPlatform(OtaStore(tmp_path / "ota.sqlite3"), counter_path=tmp_path / "c.json")
    platform.add_card("card", eid=EID, iccid=ICCID)
    platform.put_scp81_keyset("card", "tls", domain="MNO-SD", psk_identity=IDENTITY, psk=PSK.hex(),
                              retry_counter=2, retry_delay=0)
    return platform


@pytest.fixture
def server(platform: OtaPlatform):
    ras = scp81.RemoteAdministrationServer(platform, host="127.0.0.1", port=0, tls="both")
    ras.start()
    yield ras
    ras.stop()


def _queue_two(platform: OtaPlatform) -> tuple[int, int]:
    ram = platform.queue("card", "tls", kind="ram", fmt="expanded-indefinite", script_text=GET_DATA_66)
    rfm = platform.queue("card", "tls", kind="rfm", fmt="expanded", script_text=SELECT_MF, target_aid=RFM_AID)
    return ram.id, rfm.id


class Agent:
    """The card's side of one TLS connection: POSTs in, responses out (Amendment B clause 3.4)."""

    def __init__(self, port: int, *, psk: bytes = PSK, identity: str = IDENTITY, tls13: bool = False,
                 ciphers: str = "PSK-AES128-CBC-SHA256") -> None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        if tls13:
            context.minimum_version = ssl.TLSVersion.TLSv1_3
        else:
            context.maximum_version = ssl.TLSVersion.TLSv1_2
            context.set_ciphers(ciphers)
        context.set_psk_client_callback(lambda hint: (identity, psk))
        raw = socket.create_connection(("127.0.0.1", port), timeout=10)
        self.sock = context.wrap_socket(raw)
        self.stream = self.sock.makefile("rb")

    def post(self, uri: str, headers: dict[str, str] | None = None, body: bytes = b"") -> tuple[str, dict, bytes]:
        lines = [f"POST {uri} HTTP/1.1", "Host: localhost", f"X-Admin-Protocol: {scp81.PROTOCOL}",
                 f"X-Admin-From: {AGENT}"]
        lines += [f"{key}: {value}" for key, value in (headers or {}).items()]
        if body:
            lines.append(f"Content-Length: {len(body)}")
        self.sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode() + body)
        status = self.stream.readline().decode().strip()
        answer: dict[str, str] = {}
        while True:
            line = self.stream.readline().decode().strip()
            if not line:
                break
            key, _, value = line.partition(":")
            answer[key.strip()] = value.strip()
        content = self.stream.read(int(answer.get("Content-Length", "0")))
        return status, answer, content

    def close(self) -> None:
        # The socket stays open while its file object is (socket._io_refs): close both.
        self.stream.close()
        self.sock.close()


def _ok(content_type: str, body: bytes) -> dict[str, str]:
    return {"Content-Type": content_type, "X-Admin-Script-Status": "ok"}


def test_a_session_serves_the_queue_and_ends(platform, server):
    ram, rfm = _queue_two(platform)
    agent = Agent(server.port)
    status, headers, body = agent.post("/gsma/adminagent")
    assert status == "HTTP/1.1 200 OK"
    assert headers["Content-Type"] == scp81.CONTENT_RAM
    assert "X-Admin-Targeted-Application" not in headers
    # SGP.02 v4.3 clause 2.4.4.4 and TS 102 226 v19 Table 5.2a: the indefinite form.
    assert body == bytes.fromhex("AE80" "2205" + GET_DATA_66 + "0000")
    answer = bytes.fromhex("AB0C" "800101" "2307" "6603730100" "9000")
    status, headers, body = agent.post(headers["X-Admin-Next-URI"], _ok(scp81.CONTENT_RAM_RESPONSE, answer), answer)
    assert status == "HTTP/1.1 200 OK"
    assert headers["Content-Type"] == scp81.CONTENT_ETSI
    assert headers["X-Admin-Targeted-Application"] == "//aid/A000000087/1002FF33FF018900000100"
    answer = bytes.fromhex("AB07" "800101" "23029000")
    status, headers, body = agent.post(headers["X-Admin-Next-URI"], _ok(scp81.CONTENT_ETSI_RESPONSE, answer), answer)
    assert status == "HTTP/1.1 204 No Content"
    assert "X-Admin-Next-URI" not in headers
    agent.close()
    assert platform.store.operation(ram).state == STATE_DONE
    assert platform.store.operation(rfm).state == STATE_DONE
    assert platform.store.operation(ram).data["scp81"]["r_apdus"][0]["data"].replace(" ", "") == "6603730100"
    # The server thread stores the ending after its 204 has gone out.
    _wait_any(platform)
    session = platform.store.sessions()[0]
    assert session.ending == scp81.ENDING_FINAL and session.data["requests"] == 3
    assert session.data["tls"]["version"] == "TLSv1.2"
    assert session.data["tls"]["cipher"] == "PSK-AES128-CBC-SHA256"


def test_tls13_in_psk_mode(platform, server):
    """In process the server offers OpenSSL's TLS 1.3 suites; a session on one outside Table 3-2 is noted."""
    _queue_two(platform)
    agent = Agent(server.port, tls13=True)
    status, _, _ = agent.post("/gsma/adminagent")
    assert status == "HTTP/1.1 200 OK"
    agent.close()
    tls = platform.store.sessions()[0].data["tls"]
    assert tls["version"] == "TLSv1.3"
    assert ("note" in tls) == (tls["cipher"] not in scp81.TABLE_3_2_SUITES)


def test_the_null_suite_of_table_3_2(platform, server):
    """TLS_PSK_WITH_NULL_SHA256: integrity without ciphering, the second TLS 1.2 suite of Table 3-2."""
    _queue_two(platform)
    agent = Agent(server.port, ciphers="PSK-NULL-SHA256:@SECLEVEL=0")
    status, _, _ = agent.post("/gsma/adminagent")
    assert status == "HTTP/1.1 200 OK"
    agent.close()
    tls = platform.store.sessions()[0].data["tls"]
    assert tls == {"version": "TLSv1.2", "cipher": "PSK-NULL-SHA256"}


def test_a_wrong_psk_ends_in_the_handshake(platform, server):
    """Clause 3.3.1.1: a failure of the TLS session is fatal; nothing is served."""
    ram, _ = _queue_two(platform)
    with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
        agent = Agent(server.port, psk=bytes(32))
        agent.post("/gsma/adminagent")
    # The session row can be written before its ending is.
    _wait_any(platform)
    session = platform.store.sessions()[0]
    assert session.ending == scp81.ENDING_TLS and session.identity == IDENTITY
    assert platform.store.operation(ram).state == STATE_CREATED


def test_the_first_request_with_a_body_is_noted(platform, server):
    _queue_two(platform)
    agent = Agent(server.port)
    agent.post("/gsma/adminagent", {"Content-Type": scp81.CONTENT_RAM_RESPONSE}, b"\x00")
    agent.close()
    notes = platform.store.sessions()[0].data["notes"]
    assert any("clause 3.4.1" in note for note in notes)


def test_a_resume_to_the_next_uri_loses_the_processed_scripts_response(platform, server):
    """Clause 3.5: the card processed the script and resumes with the next URI and no response."""
    ram, rfm = _queue_two(platform)
    agent = Agent(server.port)
    _, headers, _ = agent.post("/gsma/adminagent")
    next_uri = headers["X-Admin-Next-URI"]
    agent.close()
    _wait_broken(platform)
    agent = Agent(server.port)
    status, headers, _ = agent.post(next_uri, {"X-Admin-Resume": "true"})
    assert status == "HTTP/1.1 200 OK"
    assert headers["X-Admin-Targeted-Application"].startswith("//aid/A000000087/")
    agent.close()
    lost = platform.store.operation(ram)
    assert lost.state == STATE_ERROR and "clause 3.5" in lost.data["error"]
    session = platform.store.sessions()[0]
    assert session.data["resumes"] == 1


def test_a_resume_that_repeats_the_request_serves_the_script_again(platform, server):
    ram, _ = _queue_two(platform)
    agent = Agent(server.port)
    status, _, body = agent.post("/gsma/adminagent")
    agent.close()
    _wait_broken(platform)
    agent = Agent(server.port)
    status, headers, again = agent.post("/gsma/adminagent", {"X-Admin-Resume": "true"})
    assert status == "HTTP/1.1 200 OK" and again == body
    agent.close()
    assert platform.store.operation(ram).data["history"][-1][1].startswith("served in SCP81 session")


def test_resumes_past_the_retry_counter_are_noted(platform, server):
    """The domain's Session Retry Policy (clause 3.8.3) is 2 retries here: the third resume is past it."""
    _queue_two(platform)
    agent = Agent(server.port)
    agent.post("/gsma/adminagent")
    agent.close()
    for _ in range(3):
        _wait_broken(platform)
        agent = Agent(server.port)
        agent.post("/gsma/adminagent", {"X-Admin-Resume": "true"})
        agent.close()
    notes = platform.store.sessions()[0].data["notes"]
    assert any("past the domain's retry counter 2" in note for note in notes)


def test_a_resume_of_an_unknown_session_is_refused(platform, server):
    agent = Agent(server.port)
    status, _, _ = agent.post("/ota/admin/999/1", {"X-Admin-Resume": "true"})
    assert status == "HTTP/1.1 404 Not Found"
    agent.close()


def test_aid_header_form():
    assert scp81.aid_header("A0000005591010FFFFFFFF8900000100") == "//aid/A000000559/1010FFFFFFFF8900000100"
    assert scp81.agent_eid(AGENT) == EID


def test_a_resume_takes_over_a_connection_the_card_left_without_closing(platform, server):
    """A card that lost its bearer sends no FIN, so the server still holds the old connection when the resume
    comes (clause 3.5): the resume is served, and the old connection's end changes nothing afterwards."""
    ram, rfm = _queue_two(platform)
    first = Agent(server.port)
    _, headers, _ = first.post("/gsma/adminagent")
    second = Agent(server.port)
    status, headers, _ = second.post(headers["X-Admin-Next-URI"], {"X-Admin-Resume": "true"})
    assert status == "HTTP/1.1 200 OK" and "X-Admin-Targeted-Application" in headers
    answer = bytes.fromhex("AB07" "800101" "23029000")
    status, _, _ = second.post(headers["X-Admin-Next-URI"], _ok(scp81.CONTENT_ETSI_RESPONSE, answer), answer)
    assert status == "HTTP/1.1 204 No Content"
    second.close()
    first.close()
    _wait_any(platform)
    session = platform.store.sessions()[0]
    assert session.ending == scp81.ENDING_FINAL
    assert any("still open" in note for note in session.data["notes"])
    assert platform.store.operation(ram).state == STATE_ERROR
    assert platform.store.operation(rfm).state == STATE_DONE


def test_a_resume_inside_the_retry_delay_is_noted(tmp_path):
    platform = OtaPlatform(OtaStore(tmp_path / "ota.sqlite3"), counter_path=tmp_path / "c.json")
    platform.add_card("card", eid=EID, iccid=ICCID)
    platform.put_scp81_keyset("card", "tls", domain="MNO-SD", psk_identity=IDENTITY, psk=PSK.hex(),
                              retry_counter=3, retry_delay=600)
    _queue_two(platform)
    ras = scp81.RemoteAdministrationServer(platform, host="127.0.0.1", port=0)
    ras.start()
    try:
        agent = Agent(ras.port)
        agent.post("/gsma/adminagent")
        agent.close()
        _wait_broken(platform)
        agent = Agent(ras.port)
        agent.post("/gsma/adminagent", {"X-Admin-Resume": "true"})
        agent.close()
    finally:
        ras.stop()
    notes = platform.store.sessions()[0].data["notes"]
    assert any("under the waiting delay of 600 s" in note for note in notes)
    assert not any("past the domain's retry counter" in note for note in notes)


def test_a_late_domain_is_reported_by_its_poll_interval(platform, server):
    """Clause 3.7: a timer on the card may trigger the session; the platform reports a domain past its interval."""
    platform.put_scp81_keyset("card", "tls", domain="MNO-SD", psk_identity=IDENTITY, psk=PSK.hex(),
                              poll_interval=3600)
    assert platform.scp81_polling("card")[0]["overdue"] is True  # no session yet
    agent = Agent(server.port)
    agent.post("/gsma/adminagent")
    agent.close()
    _wait_any(platform)
    row = platform.scp81_polling("card")[0]
    assert row["overdue"] is False and row["last_session"]
    later = platform.scp81_polling("card", now="2099-01-01T00:00:00+00:00")[0]
    assert later["overdue"] is True


_CCM_CLIENT = r"""
import socket, ssl, sys
context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
context.check_hostname = False
context.verify_mode = ssl.CERT_NONE
context.minimum_version = ssl.TLSVersion.TLSv1_3
context.set_psk_client_callback(lambda hint: (sys.argv[2], bytes.fromhex(sys.argv[3])))
with context.wrap_socket(socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=10)) as tls:
    tls.sendall(b"POST /gsma/adminagent HTTP/1.1\r\nHost: localhost\r\n"
                b"X-Admin-Protocol: globalplatform-remote-admin/1.0\r\nX-Admin-From: //se-id/eid/1\r\n\r\n")
    print(tls.version(), tls.cipher()[0], tls.recv(64).split(b"\r\n")[0].decode())
"""


def test_the_background_server_offers_the_ccm_suite_and_stops_by_its_pid(tmp_path, monkeypatch):
    """SERVE start: the server runs in its own process under an OpenSSL configuration with Table 3-2's TLS 1.3
    suites; a client offering only TLS_AES_128_CCM_SHA256 gets a session. SERVE stop ends it by its pid."""
    store = tmp_path / "store"
    monkeypatch.setenv("YGGDRASIM_LOCAL_OTA_STORE", str(store))
    platform = OtaPlatform(OtaStore.default(), counter_path=tmp_path / "c.json")
    platform.add_card("card", eid=EID, iccid=ICCID)
    platform.put_scp81_keyset("card", "tls", domain="MNO-SD", psk_identity=IDENTITY, psk=PSK.hex())
    platform.queue("card", "tls", kind="ram", fmt="expanded", script_text=GET_DATA_66)
    status = scp81.start_background("127.0.0.1", 0, "both")
    try:
        assert "TLS_AES_128_CCM_SHA256" in status["suites"] and "TLS_AES_256_GCM_SHA384" not in status["suites"]
        conf = tmp_path / "ccm.cnf"
        conf.write_text(scp81.OPENSSL_CONF_TEXT.replace("TLS_AES_128_CCM_SHA256:TLS_AES_128_GCM_SHA256",
                                                        "TLS_AES_128_CCM_SHA256"), encoding="utf-8")
        client = subprocess.run([sys.executable, "-c", _CCM_CLIENT, str(status["port"]), IDENTITY, PSK.hex()],
                                capture_output=True, text=True, timeout=60, env=dict(os.environ, OPENSSL_CONF=str(conf)))
        assert client.stdout.split() == ["TLSv1.3", "TLS_AES_128_CCM_SHA256", "HTTP/1.1", "200", "OK"], client.stderr
    finally:
        assert scp81.stop_background() is True
    assert scp81.read_status() is None
    session = platform.store.sessions()[0]
    assert session.data["tls"] == {"version": "TLSv1.3", "cipher": "TLS_AES_128_CCM_SHA256"}


def _wait_any(platform: OtaPlatform) -> None:
    import time

    for _ in range(100):
        sessions = platform.store.sessions()
        if sessions and sessions[0].ending:
            return
        time.sleep(0.05)


def _wait_broken(platform: OtaPlatform) -> None:
    import time

    for _ in range(100):
        sessions = platform.store.sessions()
        if sessions and sessions[0].ending == scp81.ENDING_BROKEN:
            return
        time.sleep(0.05)
    raise AssertionError("the session was not left broken")


def _card_os_probe() -> Path | None:
    """The external card OS's SCP81 probe, named by ``CARD_OS_SCP81_PROBE`` (``<probe> aid``, ``<probe> <port> <identity>``)."""
    value = os.environ.get("CARD_OS_SCP81_PROBE", "").strip()
    probe = Path(value) if value else None
    if probe is not None and probe.is_file() and os.access(probe, os.X_OK):
        return probe
    return None


@pytest.mark.skipif(_card_os_probe() is None, reason="CARD_OS_SCP81_PROBE names no card OS SCP81 probe")
def test_card_os_scp81_agent_runs_a_session_against_the_server(platform):
    """The external card (its reference image's MNO-SD-5 parameters and key set) opens the session; this server serves a
    RAM string, then an RFM string to the RFM instance by its AID (TS 102 225 v19 clause 8), then ends it."""
    probe = _card_os_probe()
    aid_text = subprocess.run([str(probe), "aid"], capture_output=True, text=True, timeout=60).stdout.strip()
    assert aid_text.startswith("//aid/")
    rid, pix = aid_text[len("//aid/"):].split("/")
    ram = platform.queue("card", "tls", kind="ram", fmt="expanded", script_text=GET_DATA_66).id
    rfm = platform.queue("card", "tls", kind="rfm", fmt="expanded", script_text=SELECT_MF, target_aid=rid + pix).id
    ras = scp81.RemoteAdministrationServer(platform, host="127.0.0.1", port=0, tls="1.2")
    ras.start()
    try:
        done = subprocess.run([str(probe), str(ras.port), IDENTITY], capture_output=True, text=True, timeout=300)
    finally:
        ras.stop()
    fields = dict(word.split("=", 1) for word in done.stdout.split() if "=" in word)
    assert done.returncode == 0, done.stdout + done.stderr
    assert fields.get("end") == "1" and fields.get("strings") == "2" and fields.get("requests") == "3"
    assert platform.store.operation(ram).state == STATE_DONE
    assert platform.store.operation(rfm).state == STATE_DONE
    assert platform.store.sessions()[0].ending == scp81.ENDING_FINAL
    # The card answered each string: an R-APDU per command with its status word.
    for operation_id in (ram, rfm):
        responses = platform.store.operation(operation_id).data["scp81"]["r_apdus"]
        assert responses and responses[-1]["sw"]
