"""The reference stack must own its ports from the moment it picks them (a CI start-up race)."""

import socket

import httpx
import pytest
from fastapi import FastAPI

from warpy import stack


def _try_bind(port: int) -> None:
    with socket.socket() as other:
        other.bind(("127.0.0.1", port))


def test_chosen_ports_stay_taken_until_the_server_uses_them() -> None:
    sockets = stack.bind_sockets()
    try:
        assert set(sockets) == set(stack.DEFAULT_PORTS)
        for sock in sockets.values():
            with pytest.raises(OSError):
                _try_bind(sock.getsockname()[1])
    finally:
        for sock in sockets.values():
            sock.close()


def test_a_taken_fixed_port_fails_at_once_and_releases_the_others() -> None:
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        free = stack.bind_sockets()
        ports = {name: sock.getsockname()[1] for name, sock in free.items()}
        for sock in free.values():
            sock.close()
        ports["business"] = taken.getsockname()[1]  # the last one bound

        with pytest.raises(OSError):
            stack.bind_sockets(ports)

    _try_bind(ports["control"])  # released again


def test_server_serves_on_the_bound_socket_and_closes_it_on_stop() -> None:
    sockets = stack.bind_sockets()
    port = sockets["control"].getsockname()[1]
    app = FastAPI()

    @app.get("/healthz")
    def healthz() -> dict:
        return {"ok": True}

    server = stack._Server("control", app, sockets["control"])
    try:
        server.start()
        assert httpx.get(f"http://127.0.0.1:{port}/healthz", timeout=5.0).json() == {"ok": True}
    finally:
        server.stop()
        for sock in sockets.values():
            sock.close()
    assert sockets["control"].fileno() == -1
