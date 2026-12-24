"""Transparent loopback TCP forwarding fixture. Never terminates TLS."""
import select
import socket
import socketserver
import threading


def forward(client, upstream, idle_timeout=20):
    # TCP EOF is directional. If one side sends FIN after its request,
    # the other side may still have a complete response to send.
    #
    # Do not close both sockets on the first EOF: that truncates a valid
    # response and can manifest as RemoteProtocolError in an HTTP client.
    peers = {client: upstream, upstream: client}
    reading = set(peers)
    while reading:
        readable, _, _ = select.select(list(reading), [], [], idle_timeout)
        if not readable:
            return
        for source in readable:
            target = peers[source]
            data = source.recv(65536)
            if data:
                target.sendall(data)
            else:
                reading.remove(source)
                try:
                    target.shutdown(socket.SHUT_WR)
                except OSError:
                    # The target may already have finished closing. The
                    # other direction must still be allowed to drain.
                    pass


class _Forwarder(socketserver.BaseRequestHandler):
    def handle(self):
        with self.server.mutex:
            self.server.accepted += 1
        try:
            with socket.create_connection(self.server.backend, timeout=5) as upstream:
                upstream.settimeout(20)
                self.request.settimeout(20)
                forward(self.request, upstream)
        except (OSError, ValueError) as error:
            # Keep diagnostics metadata-only: data and credentials are TLS
            # ciphertext, and nothing from socket buffers is logged.
            with self.server.mutex:
                self.server.failures[type(error).__name__] = (
                    self.server.failures.get(type(error).__name__, 0) + 1
                )


class TLSForwarder(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, backend):
        self.backend = backend
        self.accepted = 0
        self.failures = {}
        self.mutex = threading.Lock()
        super().__init__(address, _Forwarder)


def verify_half_close():
    """Deterministic TCP FIN regression, independent of TLS/OAuth setup."""
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(5)
        failures = []

        def backend():
            try:
                with listener.accept()[0] as connection:
                    connection.settimeout(5)
                    data = bytearray()
                    while True:
                        chunk = connection.recv(64)
                        if not chunk:
                            break
                        data.extend(chunk)
                    assert data == b"fixture request"
                    connection.sendall(b"fixture response")
                    connection.shutdown(socket.SHUT_WR)
            except Exception as error:
                failures.append(error)

        worker = threading.Thread(target=backend, daemon=True)
        worker.start()
        with TLSForwarder(("127.0.0.1", 0), listener.getsockname()) as proxy:
            thread = threading.Thread(target=proxy.serve_forever, daemon=True)
            thread.start()
            try:
                with socket.create_connection(proxy.server_address, timeout=5) as client:
                    client.sendall(b"fixture request")
                    client.shutdown(socket.SHUT_WR)
                    actual = bytearray()
                    while True:
                        data = client.recv(64)
                        if not data:
                            break
                        actual.extend(data)
                    assert actual == b"fixture response", bytes(actual)
                worker.join(5)
                assert not worker.is_alive()
                assert not failures, failures
            finally:
                proxy.shutdown()
                thread.join(5)


if __name__ == "__main__":
    verify_half_close()
    print("PASS transparent proxy preserves response after client half-close")
