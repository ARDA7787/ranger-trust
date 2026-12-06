"""A small in-memory stand-in for Ranger Admin's public REST API v2, for offline tests.

It implements only what warpy.ranger.admin uses, plus the Ranger checks that
matter to it: basic auth, a service needs its service definition, a policy needs
its service, policy names are unique per service, and two policies of the same
type may not have exactly the same resources.
"""

import base64
import json
import socket
import threading
import time

import uvicorn
from fastapi import FastAPI, HTTPException, Request

USERNAME, PASSWORD = "admin", "rangerR0cks!"


class FakeRanger:
    def __init__(self):
        self.servicedefs: dict[str, dict] = {}
        self.services: dict[str, dict] = {}
        self.policies: dict[int, dict] = {}
        self.users: set[str] = set()
        self.groups: set[str] = {"public"}
        self.next_id = 1
        self.app = self._build_app()

    def _check_auth(self, request: Request) -> None:
        expected = "Basic " + base64.b64encode(f"{USERNAME}:{PASSWORD}".encode()).decode()
        if request.headers.get("authorization") != expected:
            raise HTTPException(401, "authentication failed")

    def _check_policy(self, policy: dict, policy_id: int | None) -> None:
        if policy["service"] not in self.services:
            raise HTTPException(400, f"service {policy['service']} does not exist")
        for kind in ("policyItems", "denyPolicyItems", "dataMaskPolicyItems", "rowFilterPolicyItems"):
            for item in policy.get(kind) or []:
                for group in item.get("groups") or []:
                    if group not in self.groups:
                        raise HTTPException(400, f"Group name: {group} specified in policy does not exist")
                for user in item.get("users") or []:
                    if user != "{USER}" and user not in self.users:
                        raise HTTPException(400, f"User name: {user} specified in policy does not exist")
        signature = json.dumps(policy["resources"], sort_keys=True)
        for other_id, other in self.policies.items():
            if other_id == policy_id or other["service"] != policy["service"]:
                continue
            if other["name"] == policy["name"]:
                raise HTTPException(400, f"policy name {policy['name']} already exists")
            same_type = other.get("policyType", 0) == policy.get("policyType", 0)
            if same_type and json.dumps(other["resources"], sort_keys=True) == signature:
                raise HTTPException(400, f"Another policy already exists for matching resource: {other['name']}")

    def _build_app(self) -> FastAPI:
        app = FastAPI()
        base = "/service/public/v2/api"

        @app.get(base + "/servicedef/name/{name}")
        def get_servicedef(name: str, request: Request) -> dict:
            self._check_auth(request)
            if name not in self.servicedefs:
                raise HTTPException(404, "not found")
            return self.servicedefs[name]

        @app.post(base + "/servicedef")
        def create_servicedef(body: dict, request: Request) -> dict:
            self._check_auth(request)
            self.servicedefs[body["name"]] = {**body, "id": len(self.servicedefs) + 1}
            return self.servicedefs[body["name"]]

        @app.get(base + "/service/name/{name}")
        def get_service(name: str, request: Request) -> dict:
            self._check_auth(request)
            if name not in self.services:
                raise HTTPException(404, "not found")
            return self.services[name]

        @app.post(base + "/service")
        def create_service(body: dict, request: Request) -> dict:
            self._check_auth(request)
            if body["type"] not in self.servicedefs:
                raise HTTPException(400, f"service type {body['type']} unknown")
            self.services[body["name"]] = {**body, "id": len(self.services) + 1}
            return self.services[body["name"]]

        def not_found(name: str) -> HTTPException:
            # Ranger 2.9 answers 400 DATA_NOT_FOUND for a missing user or group.
            return HTTPException(400, {"msgDesc": f"{name} is Not Found", "messageList": [{"name": "DATA_NOT_FOUND"}]})

        @app.get("/service/xusers/groups/groupName/{name}")
        def get_group(name: str, request: Request) -> dict:
            self._check_auth(request)
            if name not in self.groups:
                raise not_found(name)
            return {"name": name}

        @app.post("/service/xusers/secure/groups")
        def create_group(body: dict, request: Request) -> dict:
            self._check_auth(request)
            self.groups.add(body["name"])
            return body

        @app.get("/service/xusers/users/userName/{name}")
        def get_user(name: str, request: Request) -> dict:
            self._check_auth(request)
            if name not in self.users:
                raise not_found(name)
            return {"name": name}

        @app.post("/service/xusers/secure/users")
        def create_user(body: dict, request: Request) -> dict:
            self._check_auth(request)
            if len(body.get("password", "")) < 8:
                raise HTTPException(400, "password too weak")
            self.users.add(body["name"])
            return {**body, "password": "*****"}

        @app.get(base + "/service/{service}/policy")
        def list_policies(service: str, request: Request) -> list[dict]:
            self._check_auth(request)
            return [p for p in self.policies.values() if p["service"] == service]

        @app.post(base + "/policy")
        def create_policy(body: dict, request: Request) -> dict:
            self._check_auth(request)
            self._check_policy(body, None)
            policy = {**body, "id": self.next_id, "version": 1}
            self.policies[self.next_id] = policy
            self.next_id += 1
            return policy

        @app.put(base + "/policy/{policy_id}")
        def update_policy(policy_id: int, body: dict, request: Request) -> dict:
            self._check_auth(request)
            if policy_id not in self.policies:
                raise HTTPException(404, "not found")
            self._check_policy(body, policy_id)
            policy = {**body, "id": policy_id, "version": self.policies[policy_id]["version"] + 1}
            self.policies[policy_id] = policy
            return policy

        @app.delete(base + "/policy/{policy_id}", status_code=204)
        def delete_policy(policy_id: int, request: Request) -> None:
            self._check_auth(request)
            if self.policies.pop(policy_id, None) is None:
                raise HTTPException(404, "not found")

        return app


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class RunningServer:
    """Run a FastAPI app with uvicorn in a background thread on a free port."""

    def __init__(self, app: FastAPI):
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="warning"))
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self) -> "RunningServer":
        self.thread.start()
        deadline = time.monotonic() + 10
        while not self.server.started:
            if time.monotonic() > deadline:
                raise RuntimeError("fake Ranger did not start")
            time.sleep(0.01)
        return self

    def __exit__(self, *exc) -> None:
        self.server.should_exit = True
        self.thread.join(timeout=10)
