#!/usr/bin/env python3
"""End-to-end test: a fake Android phone sends to the real SharePop receiver.

Runs the receiver in-process with a headless UI, then plays the phone's side of
the protocol (connection request, UKEY2, encrypted payload frames) over TCP.

    python3 tests/test_protocol.py
"""

import hashlib
import hmac
import importlib.machinery
import importlib.util
import os
import socket
import struct
import sys
import tempfile
import threading
import time
import unittest

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HERE = os.path.dirname(os.path.abspath(__file__))
_loader = importlib.machinery.SourceFileLoader(
    "sharepop", os.path.join(HERE, "..", "src", "sharepop"))
_spec = importlib.util.spec_from_loader("sharepop", _loader)
sp = importlib.util.module_from_spec(_spec)
_loader.exec_module(sp)
pb, Msg = sp.pb, sp.Msg


class HeadlessUI:
    def __init__(self, accept=True):
        self.accept = accept
        self.asked = []
        self.done = threading.Event()
        self.result = None
        self.failure = None
        self.progress_calls = 0

    def ask(self, conn, answer):
        self.asked.append((conn.sender_name, conn.pin, sp.describe(conn)))
        answer(self.accept)

    def progress(self, conn, done, total):
        self.progress_calls += 1

    def finished(self, conn, files, texts, wifi):
        self.result = (files, texts, wifi)
        self.done.set()

    def failed(self, conn, message):
        self.failure = message
        self.done.set()

    def closed(self, conn):
        self.done.set()

    def notify(self, title, body):
        pass


OPEN_PHONES = []


class FakePhone:
    """Client (sender) side of the protocol, written independently of the server."""

    def __init__(self, port, name="Test Pixel"):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=10)
        OPEN_PHONES.append(self)
        self.name = name
        self.in_seq = self.out_seq = 0

    def send(self, data):
        self.sock.sendall(struct.pack(">I", len(data)) + data)

    def recv(self):
        hdr = self._exact(4)
        return self._exact(struct.unpack(">I", hdr)[0])

    def _exact(self, n):
        buf = b""
        while len(buf) < n:
            c = self.sock.recv(n - len(buf))
            if not c:
                raise ConnectionError("closed")
            buf += c
        return buf

    def handshake(self):
        info = sp.make_endpoint_info(self.name, device_type=1)
        self.send(sp.offline_frame(sp.CONNECTION_REQUEST, 2, pb(
            (1, "ABCD"), (6, info), (5, getattr(self, "mediums", [5])))))

        key = ec.generate_private_key(ec.SECP256R1())
        n = key.public_key().public_numbers()
        gpk = pb((1, 1), (2, pb((1, sp.java_bigint_bytes(n.x)), (2, sp.java_bigint_bytes(n.y)))))
        client_finish = pb((1, 4), (2, pb((1, gpk))))
        commitment = hashlib.sha512(client_finish).digest()
        client_init = pb((1, 2), (2, pb(
            (1, 1), (2, os.urandom(32)),
            (3, [pb((1, 200), (2, os.urandom(64))), pb((1, 100), (2, commitment))]),
            (4, "AES_256_CBC-HMAC_SHA256"))))
        self.send(client_init)
        server_init = self.recv()
        si = Msg(Msg(server_init).bytes(2))
        assert si.int(3) == 100
        peer = Msg(si.bytes(4)).msg(2)
        pub = ec.EllipticCurvePublicNumbers(
            int.from_bytes(peer.bytes(1), "big"), int.from_bytes(peer.bytes(2), "big"),
            ec.SECP256R1()).public_key()
        self.send(client_finish)

        dhs = hashlib.sha256(key.exchange(ec.ECDH(), pub)).digest()
        t = client_init + server_init
        auth = sp.hkdf(dhs, b"UKEY2 v1 auth", t)
        nxt = sp.hkdf(dhs, b"UKEY2 v1 next", t)
        c = sp.hkdf(nxt, sp.D2D_SALT, b"client")
        s = sp.hkdf(nxt, sp.D2D_SALT, b"server")
        # Client perspective: encrypt with the client keys, decrypt with the server keys.
        self.enc_key = sp.hkdf(c, sp.SECUREMESSAGE_SALT, b"ENC:2")
        self.send_hmac = sp.hkdf(c, sp.SECUREMESSAGE_SALT, b"SIG:1")
        self.dec_key = sp.hkdf(s, sp.SECUREMESSAGE_SALT, b"ENC:2")
        self.recv_hmac = sp.hkdf(s, sp.SECUREMESSAGE_SALT, b"SIG:1")
        self.pin = sp.pin_from_auth(auth)

        self.send(sp.offline_frame(sp.CONNECTION_RESPONSE, 3, pb((3, 1), (4, pb((1, 1))))))
        resp = Msg(self.recv()).msg(2)
        assert resp.int(1) == sp.CONNECTION_RESPONSE and resp.msg(3).int(3) == 1

    def send_secure(self, offline):
        self.out_seq += 1
        d2d = pb((1, offline), (2, self.out_seq))
        iv = os.urandom(16)
        p = padding.PKCS7(128).padder()
        e = Cipher(algorithms.AES(self.enc_key), modes.CBC(iv)).encryptor()
        body = e.update(p.update(d2d) + p.finalize()) + e.finalize()
        hb = pb((1, pb((1, 1), (2, 2), (5, iv), (6, pb((1, 13), (2, 1))))), (2, body))
        self.send(pb((1, hb), (2, hmac.new(self.send_hmac, hb, hashlib.sha256).digest())))

    def recv_secure(self):
        sm = Msg(self.recv())
        hb_raw = sm.bytes(1)
        assert hmac.compare_digest(hmac.new(self.recv_hmac, hb_raw, hashlib.sha256).digest(),
                                   sm.bytes(2))
        hb = Msg(hb_raw)
        d = Cipher(algorithms.AES(self.dec_key), modes.CBC(hb.msg(1).bytes(5))).decryptor()
        u = padding.PKCS7(128).unpadder()
        d2d = Msg(u.update(d.update(hb.bytes(2)) + d.finalize()) + u.finalize())
        self.in_seq += 1
        assert d2d.int(2) == self.in_seq, "server sequence number"
        return Msg(d2d.bytes(1)).msg(2)

    def recv_sharing(self):
        """Next sharing frame (V1Frame), skipping keep-alives."""
        buf = b""
        while True:
            v1 = self.recv_secure()
            if v1.int(1) == sp.KEEP_ALIVE:
                continue
            if v1.int(1) == sp.DISCONNECTION:
                return None
            ch = v1.msg(4).msg(3)
            buf += ch.bytes(3)
            if ch.int(1) & 1:
                return Msg(buf).msg(2)

    def send_bytes(self, pid, data):
        hdr = pb((1, pid), (2, sp.BYTES), (3, len(data)))
        self.send_secure(sp.offline_frame(sp.PAYLOAD_TRANSFER, 4, pb(
            (1, 1), (2, hdr), (3, pb((1, 0), (2, 0), (3, data))))))
        self.send_secure(sp.offline_frame(sp.PAYLOAD_TRANSFER, 4, pb(
            (1, 1), (2, hdr), (3, pb((1, 1), (2, len(data)))))))

    def send_sharing(self, ftype, field, body):
        self.send_bytes(1234567, sp.sharing_frame(ftype, field, body))

    def send_file(self, pid, data, chunk=512 * 1024):
        hdr = pb((1, pid), (2, sp.FILE), (3, len(data)))
        for off in range(0, len(data), chunk):
            self.send_secure(sp.offline_frame(sp.PAYLOAD_TRANSFER, 4, pb(
                (1, 1), (2, hdr), (3, pb((1, 0), (2, off), (3, data[off:off + chunk]))))))
        self.send_secure(sp.offline_frame(sp.PAYLOAD_TRANSFER, 4, pb(
            (1, 1), (2, hdr), (3, pb((1, 1), (2, len(data)))))))

    def negotiate(self, intro):
        v1 = self.recv_sharing()
        assert v1.int(1) == sp.PAIRED_KEY_ENCRYPTION
        self.send_sharing(sp.PAIRED_KEY_ENCRYPTION, 4, pb((1, os.urandom(72)), (2, os.urandom(6))))
        v1 = self.recv_sharing()
        assert v1.int(1) == sp.PAIRED_KEY_RESULT and v1.msg(5).int(1) == 3
        self.send_sharing(sp.PAIRED_KEY_RESULT, 5, pb((1, 3)))
        self.send_sharing(sp.INTRODUCTION, 2, intro)
        v1 = self.recv_sharing()
        assert v1.int(1) == sp.RESPONSE
        return v1.msg(3).int(1)


class ProtocolTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        while OPEN_PHONES:
            OPEN_PHONES.pop().sock.close()

    def start(self, ui):
        server = sp.Server("Test PC", 0, self.tmp, ui)
        threading.Thread(target=server._accept_loop, daemon=True).start()
        self.addCleanup(server.stop)
        return server.port

    def test_files_and_text(self):
        ui = HeadlessUI(accept=True)
        phone = FakePhone(self.start(ui))
        phone.handshake()
        big = os.urandom(3 * 1024 * 1024 + 123)
        small = "héllo wörld\n".encode()
        neg_id = -42  # payload ids are int64 and may be negative
        intro = pb(
            (1, [pb((1, "photo.jpg"), (2, 1), (3, 11), (4, len(big)), (5, "image/jpeg")),
                 pb((1, "../../evil.txt"), (2, 5), (3, neg_id), (4, len(small)))]),
            (2, [pb((2, "https://example.com"), (3, 2), (4, 77), (5, 19))]))
        self.assertEqual(phone.negotiate(intro), sp.ACCEPT)
        self.assertEqual(ui.asked[0][0], "Test Pixel")
        self.assertEqual(ui.asked[0][1], phone.pin, "PIN must match on both sides")
        phone.send_file(11, big)
        phone.send_file(neg_id, small)
        phone.send_bytes(77, b"https://example.com")
        self.assertTrue(ui.done.wait(10))
        self.assertIsNone(ui.failure)
        files, texts, _ = ui.result
        names = sorted(os.listdir(self.tmp))
        self.assertEqual(names, ["evil.txt", "photo.jpg"], "no path traversal")
        with open(os.path.join(self.tmp, "photo.jpg"), "rb") as fh:
            self.assertEqual(fh.read(), big)
        with open(os.path.join(self.tmp, "evil.txt"), "rb") as fh:
            self.assertEqual(fh.read(), small)
        self.assertEqual(texts, [("https://example.com", sp.TEXT_URL)])
        self.assertIsNone(phone.recv_sharing(), "server should send disconnection")

    def test_decline(self):
        ui = HeadlessUI(accept=False)
        phone = FakePhone(self.start(ui))
        phone.handshake()
        intro = pb((1, pb((1, "a.bin"), (3, 5), (4, 10))))
        self.assertEqual(phone.negotiate(intro), sp.REJECT)
        self.assertEqual(os.listdir(self.tmp), [])

    def test_existing_file_not_overwritten(self):
        with open(os.path.join(self.tmp, "a.txt"), "w") as fh:
            fh.write("keep me")
        ui = HeadlessUI()
        phone = FakePhone(self.start(ui))
        phone.handshake()
        phone.negotiate(pb((1, pb((1, "a.txt"), (3, 5), (4, 3)))))
        phone.send_file(5, b"new")
        self.assertTrue(ui.done.wait(10))
        self.assertEqual(sorted(os.listdir(self.tmp)), ["a (1).txt", "a.txt"])
        with open(os.path.join(self.tmp, "a.txt")) as fh:
            self.assertEqual(fh.read(), "keep me")

    def test_sender_disconnects_midway_removes_partial(self):
        ui = HeadlessUI()
        phone = FakePhone(self.start(ui))
        phone.handshake()
        phone.negotiate(pb((1, pb((1, "big.bin"), (3, 9), (4, 1000)))))
        hdr = pb((1, 9), (2, sp.FILE), (3, 1000))
        phone.send_secure(sp.offline_frame(sp.PAYLOAD_TRANSFER, 4, pb(
            (1, 1), (2, hdr), (3, pb((1, 0), (2, 0), (3, b"x" * 100))))))
        phone.sock.close()
        self.assertTrue(ui.done.wait(10))
        self.assertIsNotNone(ui.failure)
        self.assertEqual(os.listdir(self.tmp), [])

    def test_tampered_message_rejected(self):
        ui = HeadlessUI()
        phone = FakePhone(self.start(ui))
        phone.handshake()
        phone.recv_sharing()
        phone.send_hmac = os.urandom(32)  # wrong key: signature check must fail
        phone.send_sharing(sp.PAIRED_KEY_RESULT, 5, pb((1, 3)))
        self.assertTrue(ui.done.wait(10))
        self.assertEqual(ui.asked, [])


class SendRecorder:
    def __init__(self):
        self.events = []
        self.done = threading.Event()
        self.pins = []

    def status(self, t, text):
        self.events.append(("status", text))

    def pin(self, t, pin):
        self.pins.append(pin)

    def progress(self, t, done, total):
        self.events.append(("progress", done, total))

    def sent(self, t):
        self.events.append(("sent",))

    def declined(self, t, why):
        self.events.append(("declined", why))

    def failed(self, t, message):
        self.events.append(("failed", message))

    def closed(self, t):
        self.done.set()


class SendTest(unittest.TestCase):
    """This computer sends to another SharePop receiver (the same protocol a phone speaks)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.out = tempfile.mkdtemp()

    def receiver(self, ui):
        server = sp.Server("Receiver PC", 0, self.tmp, ui)
        threading.Thread(target=server._accept_loop, daemon=True).start()
        self.addCleanup(server.stop)
        dev = sp.Device("k", "Receiver PC", "computer", "h", server.port)
        dev.addresses = ["127.0.0.1"]
        return dev

    def test_send_files_and_text(self):
        rui = HeadlessUI(accept=True)
        dev = self.receiver(rui)
        big = os.urandom(2 * 1024 * 1024 + 7)
        path = os.path.join(self.out, "holiday photo.jpg")
        with open(path, "wb") as fh:
            fh.write(big)
        empty = os.path.join(self.out, "empty.txt")
        open(empty, "w").close()
        items = [sp.OutgoingItem(path=path), sp.OutgoingItem(path=empty),
                 sp.OutgoingItem(text="https://example.org/x")]
        rec = SendRecorder()
        t = sp.Outgoing(dev, items, "Laptop", rec)
        t.start()
        self.assertTrue(rec.done.wait(15))
        self.assertIn(("sent",), rec.events, rec.events)
        self.assertEqual(rui.asked[0][0], "Laptop")
        self.assertEqual(rui.asked[0][1], rec.pins[0], "PIN must match on both sides")
        with open(os.path.join(self.tmp, "holiday photo.jpg"), "rb") as fh:
            self.assertEqual(fh.read(), big)
        self.assertEqual(os.path.getsize(os.path.join(self.tmp, "empty.txt")), 0)
        self.assertEqual(rui.result[1], [("https://example.org/x", sp.TEXT_URL)])

    def test_send_declined(self):
        dev = self.receiver(HeadlessUI(accept=False))
        path = os.path.join(self.out, "a.bin")
        with open(path, "wb") as fh:
            fh.write(b"abc")
        rec = SendRecorder()
        sp.Outgoing(dev, [sp.OutgoingItem(path=path)], "Laptop", rec).start()
        self.assertTrue(rec.done.wait(10))
        self.assertEqual(rec.events[-1][0], "declined")
        self.assertEqual(os.listdir(self.tmp), [])

    def test_unreachable(self):
        dev = sp.Device("k", "Gone", "phone", "h", 1)
        dev.addresses = ["127.0.0.1"]
        rec = SendRecorder()
        sp.Outgoing(dev, [sp.OutgoingItem(text="hi")], "Laptop", rec).start()
        self.assertTrue(rec.done.wait(15))
        self.assertEqual(rec.events[-1][0], "failed")

    def test_browser_parses_avahi(self):
        seen = []
        b = sp.Browser(seen.append)
        info = sp.b64url(sp.make_endpoint_info("Pixel 9", device_type=1))
        b.handle_line('=;wlan0;IPv6;I0FCQ0T8n14AAA;_FC9F5ED42C8A._tcp;local;'
                      'pixel.local;fe80::1;4242;"n=%s"' % info)
        b.handle_line('=;wlan0;IPv4;I0FCQ0T8n14AAA;_FC9F5ED42C8A._tcp;local;'
                      'pixel.local;192.168.1.9;4242;"n=%s"' % info)
        d = seen[-1][0]
        self.assertEqual((d.name, d.kind, d.port), ("Pixel 9", "phone", 4242))
        self.assertEqual(d.addresses, ["192.168.1.9", "fe80::1%wlan0"])
        hidden = sp.b64url(bytes([0x12]) + os.urandom(16))
        b.handle_line('=;wlan0;IPv4;I0VGR0j8n14AAA;_FC9F5ED42C8A._tcp;local;'
                      'x.local;192.168.1.8;4242;"n=%s"' % hidden)
        self.assertTrue(b.devices["I0VGR0j8n14AAA"].hidden, "contacts-only device flagged")
        b.handle_line('-;wlan0;IPv4;I0VGR0j8n14AAA;_FC9F5ED42C8A._tcp;local')
        b.handle_line('-;wlan0;IPv4;I0FCQ0T8n14AAA;_FC9F5ED42C8A._tcp;local')
        self.assertEqual(seen[-1], [])


class LoopbackUpgrader(sp.LanUpgrader):
    def path(self):
        self.ip = "127.0.0.1"
        return pb((1, self.medium), (3, pb((1, socket.inet_aton(self.ip)), (2, self.port))),
                  (7, False), (9, True))


class UpgradeTest(unittest.TestCase):
    """A phone starts on one link (Bluetooth in real life), then moves to Wi-Fi."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.ui = HeadlessUI()
        self.server = sp.Server("Test PC", 0, self.tmp, self.ui)
        threading.Thread(target=self.server._accept_loop, daemon=True).start()
        lsock = socket.socket()
        lsock.bind(("127.0.0.1", 0))
        lsock.listen(1)

        def serve():
            c, a = lsock.accept()
            self.server.receive(c, a, upgrader=LoopbackUpgrader(self.server.port))
        threading.Thread(target=serve, daemon=True).start()
        self.phone = FakePhone(lsock.getsockname()[1])
        self.phone.mediums = [5, 8, 3]
        self.phone.handshake()
        lsock.close()

    def tearDown(self):
        self.server.stop()
        while OPEN_PHONES:
            OPEN_PHONES.pop().sock.close()

    def bwu(self, event, body=b""):
        return sp.offline_frame(sp.BANDWIDTH_UPGRADE, 5, pb((1, event)) + body)

    def next_event(self):
        while True:
            v1 = self.phone.recv_secure()
            if v1.int(1) == sp.BANDWIDTH_UPGRADE:
                return v1.msg(5)

    def offered(self):
        ev = self.next_event()
        self.assertEqual(ev.int(1), sp.UPGRADE_PATH_AVAILABLE)
        self.assertEqual(ev.msg(2).int(1), sp.MEDIUM_WIFI_LAN)
        lan = ev.msg(2).msg(3)
        self.assertEqual(lan.int(2), self.server.port)
        return socket.inet_ntoa(lan.bytes(1)), lan.int(2)

    def introduce(self, addr, endpoint_id="ABCD"):
        new = socket.create_connection(addr, timeout=10)
        self.addCleanup(new.close)
        intro = self.bwu(sp.CLIENT_INTRODUCTION, pb((3, pb((1, endpoint_id)))))
        new.sendall(struct.pack(">I", len(intro)) + intro)
        return new

    def join(self, addr):
        new = self.introduce(addr)
        ln = struct.unpack(">I", new.recv(4))[0]
        ack = Msg(new.recv(ln)).msg(2).msg(5)
        self.assertEqual(ack.int(1), sp.CLIENT_INTRODUCTION_ACK)
        return new

    def switch(self, new):
        """The rest of the change, after both sides are on the new link."""
        phone = self.phone
        phone.send_secure(self.bwu(sp.LAST_WRITE_TO_PRIOR_CHANNEL))
        self.assertEqual(self.next_event().int(1), sp.LAST_WRITE_TO_PRIOR_CHANNEL)
        phone.send_secure(self.bwu(sp.SAFE_TO_CLOSE_PRIOR_CHANNEL))
        self.assertEqual(self.next_event().int(1), sp.SAFE_TO_CLOSE_PRIOR_CHANNEL)
        # Old link: plaintext disconnection from the server, then it is done.
        ln = struct.unpack(">I", phone._exact(4))[0]
        self.assertEqual(Msg(phone._exact(ln)).msg(2).int(1), sp.DISCONNECTION)
        old, phone.sock = phone.sock, new
        self.addCleanup(old.close)

    def introduction(self, name, size):
        phone = self.phone
        phone.send_sharing(sp.PAIRED_KEY_ENCRYPTION, 4,
                           pb((1, os.urandom(72)), (2, os.urandom(6))))
        phone.send_sharing(sp.PAIRED_KEY_RESULT, 5, pb((1, 3)))
        phone.send_sharing(sp.INTRODUCTION, 2, pb((1, pb((1, name), (3, 4), (4, size)))))

    def check_file(self, name, data):
        for _ in range(100):
            if self.ui.result or self.ui.failure:
                break
            time.sleep(0.1)
        self.assertIsNone(self.ui.failure)
        self.assertIsNotNone(self.ui.result)
        with open(os.path.join(self.tmp, name), "rb") as fh:
            self.assertEqual(fh.read(), data)

    def wait_accept(self):
        while True:
            v1 = self.phone.recv_sharing()
            if v1.int(1) == sp.RESPONSE:
                self.assertEqual(v1.msg(3).int(1), sp.ACCEPT)
                return

    def test_upgrade_then_transfer(self):
        self.switch(self.join(self.offered()))
        data = os.urandom(1500000)
        self.introduction("fast.bin", len(data))
        self.wait_accept()
        self.phone.send_file(4, data)
        self.check_file("fast.bin", data)

    def test_phone_cannot_reach_wifi(self):
        self.offered()
        self.phone.send_secure(self.bwu(sp.UPGRADE_FAILURE))
        data = os.urandom(50000)
        self.introduction("slow.bin", len(data))
        self.wait_accept()
        self.phone.send_file(4, data)
        self.check_file("slow.bin", data)
        self.assertEqual(sp.Connection.waiting, {})

    def test_file_completes_while_changing_links(self):
        addr = self.offered()
        data = os.urandom(50000)
        self.introduction("mid.bin", len(data))
        self.wait_accept()
        new = self.join(addr)
        self.phone.send_file(4, data)
        self.switch(new)
        self.check_file("mid.bin", data)
        while self.phone.recv_secure().int(1) != sp.DISCONNECTION:   # said on the new link
            pass

    def test_stranger_cannot_take_over(self):
        addr = self.offered()
        stranger = self.introduce(addr, endpoint_id="ZZZZ")
        self.assertEqual(stranger.recv(1), b"")   # hung up on
        self.switch(self.join(addr))

    def test_connection_slots_are_returned(self):
        self.switch(self.join(self.offered()))
        self.phone.sock.close()
        for _ in range(50):
            if self.server._conn_slots._value == sp.MAX_CONNECTIONS:
                return
            time.sleep(0.1)
        self.fail("connection slots leaked")


class BluetoothFormatTest(unittest.TestCase):
    def test_murmur3_vectors(self):
        self.assertEqual(sp.murmur3_x64_128(b"hello")[0], 0xcbd8a7b341bd9b02)
        self.assertEqual(sp.murmur3_x64_128(
            b"The quick brown fox jumps over the lazy dog")[0], 0xe34bbc7bbc071b6c)

    def test_bloom_filter(self):
        bits = bytearray(10)
        sp.bloom_add(bits, b"NearbySharing")
        self.assertEqual(bits.hex(), "20000010020000030000")

    def test_advertisement_layout(self):
        info = sp.make_endpoint_info("Test PC")
        mac = bytes.fromhex("020000000001")
        header, full = sp.ble_advertisements(b"SPB2", info, mac)
        self.assertEqual(len(header), 17)            # fits a legacy BLE advertisement
        self.assertEqual(header[0], 0x41)            # version 2, one GATT slot
        self.assertEqual(header[15:], b"\x00\x00")   # no L2CAP PSM
        self.assertEqual(full[0], 0x48)              # v2, socket v2, regular
        self.assertEqual(full[1:4], bytes.fromhex("fc9f5e"))
        n = int.from_bytes(full[4:8], "big")
        conn = full[8:8 + n]
        self.assertEqual(len(full), 8 + n + 2)       # + device token
        self.assertEqual(conn[0], 0x23)
        self.assertEqual(conn[4:8], b"SPB2")
        self.assertEqual(conn[8], len(info))
        self.assertEqual(conn[9:9 + len(info)], info)
        self.assertEqual(conn[9 + len(info):15 + len(info)], mac)


class UnitTest(unittest.TestCase):
    def test_pb_roundtrip(self):
        m = Msg(pb((1, -5), (2, "x"), (3, [1, 2]), (4, True)))
        self.assertEqual(m.int(1), -5)
        self.assertEqual(m.str(2), "x")
        self.assertEqual(m.f[3], [1, 2])
        self.assertEqual(m.int(4), 1)

    def test_endpoint_info(self):
        info = sp.make_endpoint_info("Sam's Galaxy", device_type=1)
        self.assertEqual(sp.parse_endpoint_info(info), ("Sam's Galaxy", "phone"))

    def test_service_name(self):
        s = sp.Server("x", 0, "/tmp", HeadlessUI())
        try:
            raw = sp.base64.urlsafe_b64decode(s.service_name() + "==")
            self.assertEqual(raw[0], 0x23)
            self.assertEqual(raw[5:], b"\xfc\x9f\x5e\x00\x00")
        finally:
            s.stop()

    def test_safe_filename_sanitization(self):
        self.assertEqual(sp.safe_filename("../../evil.txt"), "evil.txt")
        self.assertEqual(sp.safe_filename(".bashrc"), "bashrc")
        self.assertEqual(sp.safe_filename("..."), "file")
        self.assertEqual(sp.safe_filename("a\x00\r\nb.txt"), "ab.txt")
        self.assertEqual(sp.safe_filename(""), "file")

    def test_is_safe_http_url(self):
        self.assertTrue(sp.is_safe_http_url("https://example.com/path?a=1"))
        self.assertTrue(sp.is_safe_http_url("http://example.org"))
        self.assertFalse(sp.is_safe_http_url("file:///etc/passwd"))
        self.assertFalse(sp.is_safe_http_url("javascript:alert(1)"))
        self.assertFalse(sp.is_safe_http_url("ftp://example.com/file"))
        self.assertFalse(sp.is_safe_http_url("https://example.com\nfoo"))
        self.assertFalse(sp.is_safe_http_url("not a url"))

    def test_received_file_permissions_owner_only(self):
        tmp = tempfile.mkdtemp()
        path, fd = sp.open_unique(tmp, "secret.txt")
        os.close(fd)
        mode = os.stat(path).st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_bytes_negative_offset_rejected(self):
        ui = HeadlessUI()
        server = sp.Server("Test PC", 0, tempfile.mkdtemp(), ui)
        threading.Thread(target=server._accept_loop, daemon=True).start()
        self.addCleanup(server.stop)
        phone = FakePhone(server.port)
        phone.handshake()
        phone.recv_sharing()
        hdr = pb((1, 999), (2, sp.BYTES), (3, 4))
        phone.send_secure(sp.offline_frame(sp.PAYLOAD_TRANSFER, 4, pb(
            (1, 1), (2, hdr), (3, pb((1, 1), (2, -5), (3, b"test"))))))
        self.assertTrue(ui.done.wait(10))
        self.assertEqual(ui.asked, [])

    def test_nautilus_script_handles_spaces_and_globs(self):
        import subprocess
        tmp = tempfile.mkdtemp()
        fake = os.path.join(tmp, "sharepop")
        with open(fake, "w", encoding="utf-8") as fh:
            fh.write("#!/usr/bin/env python3\nimport json, sys\nprint(json.dumps(sys.argv[1:]))\n")
        os.chmod(fake, 0o755)
        script = os.path.join(HERE, "..", "data", "sharepop-nautilus-script")
        env = dict(os.environ)
        env["PATH"] = tmp + os.pathsep + env.get("PATH", "")
        env["NAUTILUS_SCRIPT_SELECTED_FILE_PATHS"] = "holiday photo.jpg\nnote [1].txt\n*.txt\n"
        out = subprocess.run([script], capture_output=True, text=True, env=env, check=True).stdout
        import json
        self.assertEqual(json.loads(out), ["--send", "holiday photo.jpg", "note [1].txt", "*.txt"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
