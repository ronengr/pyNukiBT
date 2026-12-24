"""Regression tests for the connection methods, isolated from BLE and crypto.

The actual method bodies are loaded from the chosen source file. The fake
transport deliberately models a backend retaining callbacks until disconnect
is called, including when is_connected is False. No actual lock is accessed.
"""
import ast
import asyncio
import logging
import os
from pathlib import Path
from types import SimpleNamespace
import unittest

SOURCE = Path(os.environ.get(
    "NUKI_SOURCE", Path(__file__).resolve().parents[1] / "pyNukiBT/nuki.py"
))


def load_connection_methods(establish_connection):
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    cls = next(node for node in tree.body
               if isinstance(node, ast.ClassDef) and node.name == "NukiDevice")
    names = {"connect", "disconnect", "_safe_start_notify"}
    methods = [node for node in cls.body
               if isinstance(node, ast.AsyncFunctionDef) and node.name in names]
    assert {node.name for node in methods} == names
    ns = {
        "logger": logging.getLogger("test_nuki_lifecycle"),
        "establish_connection": establish_connection,
        "BleakClientWithServiceCache": object,
    }
    exec(compile(ast.Module(body=methods, type_ignores=[]), str(SOURCE), "exec"), ns)
    return type("NukiConnectionHarness", (), {name: ns[name] for name in names})


class FakeBackend:
    def __init__(self):
        self.clients = []
        self.subscribers = []
        self.fail_connect = False
        self.events = []

    async def establish_connection(self, cls, device, name):
        self.events.append("connect")
        if self.fail_connect:
            raise OSError("connection failed")
        client = FakeClient(self)
        self.clients.append(client)
        return client

    def emit(self, char):
        for owner, subscribed_char, callback in list(self.subscribers):
            if subscribed_char == char:
                callback(char, b"simulated packet")


class FakeClient:
    def __init__(self, backend):
        self.backend = backend
        self.is_connected = True
        self.disconnect_calls = 0
        self.fail_disconnect = False

    async def start_notify(self, char, callback):
        self.backend.subscribers.append((self, char, callback))

    async def disconnect(self):
        self.disconnect_calls += 1
        self.backend.events.append("disconnect")
        if self.fail_disconnect:
            raise OSError("backend cleanup failed")
        self.is_connected = False
        self.backend.subscribers[:] = [
            entry for entry in self.backend.subscribers if entry[0] is not self
        ]


class BLELifecycleTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.backend = FakeBackend()
        cls = load_connection_methods(self.backend.establish_connection)
        self.device = cls()
        self.device._connect_lock = asyncio.Lock()
        self.device._ble_device = object()
        self.device._client = None
        self.device._address = "FAKE"
        self.device._device_type = "lock"
        self.device._const = SimpleNamespace(BLE_PAIRING_CHAR="pair", BLE_CHAR="data")
        self.received = []
        self.device._notification_handler = lambda char, data: self.received.append(data)

    async def test_ten_reconnects_do_not_accumulate_callbacks(self):
        await self.device.connect()
        for i in range(10):
            old = self.device._client
            old.is_connected = False  # remote / spontaneous disconnection
            await self.device.connect()
            self.received.clear()
            self.backend.emit("data")
            self.assertEqual(len(self.received), 1, f"reconnect {i + 1}")
            self.assertEqual(old.disconnect_calls, 1)
            self.assertEqual(len(self.backend.subscribers), 2)
        self.assertEqual(len(self.backend.clients), 11)

    async def test_connected_client_is_reused(self):
        await self.device.connect()
        client = self.device._client
        await self.device.connect()
        self.assertIs(client, self.device._client)
        self.assertEqual(client.disconnect_calls, 0)
        self.assertEqual(len(self.backend.clients), 1)

    async def test_disconnected_client_is_disposed_before_new_connection(self):
        await self.device.connect()
        self.device._client.is_connected = False
        await self.device.connect()
        self.assertEqual(self.backend.events, ["connect", "disconnect", "connect"])

    async def test_cleanup_failure_prevents_replacement_and_is_retryable(self):
        await self.device.connect()
        old = self.device._client
        old.is_connected = False
        old.fail_disconnect = True
        with self.assertRaises(OSError):
            await self.device.connect()
        self.assertIs(self.device._client, old)
        self.assertEqual(len(self.backend.clients), 1)
        old.fail_disconnect = False
        await self.device.connect()
        self.assertIsNot(self.device._client, old)
        self.assertEqual(len(self.backend.subscribers), 2)

    async def test_explicit_disconnect_when_already_disconnected(self):
        await self.device.connect()
        old = self.device._client
        old.is_connected = False
        await self.device.disconnect()
        self.assertEqual(old.disconnect_calls, 1)
        self.assertIsNone(self.device._client)
        self.assertEqual(len(self.backend.subscribers), 0)

    async def test_explicit_disconnect_is_idempotent(self):
        await self.device.connect()
        old = self.device._client
        await self.device.disconnect()
        await self.device.disconnect()
        self.assertEqual(old.disconnect_calls, 1)
        self.assertIsNone(self.device._client)

    async def test_new_connection_failure_does_not_restore_stale_client(self):
        await self.device.connect()
        old = self.device._client
        old.is_connected = False
        self.backend.fail_connect = True
        with self.assertRaises(OSError):
            await self.device.connect()
        self.assertEqual(old.disconnect_calls, 1)
        self.assertIsNone(self.device._client)
        self.backend.fail_connect = False
        await self.device.connect()
        self.assertEqual(len(self.backend.subscribers), 2)

    async def test_concurrent_reconnects_create_one_client(self):
        await self.device.connect()
        old = self.device._client
        old.is_connected = False
        await asyncio.gather(*(self.device.connect() for _ in range(5)))
        self.assertEqual(len(self.backend.clients), 2)
        self.assertEqual(old.disconnect_calls, 1)
        self.assertEqual(len(self.backend.subscribers), 2)

    async def test_disconnect_failure_retains_the_client_for_retry(self):
        await self.device.connect()
        old = self.device._client
        old.is_connected = False
        old.fail_disconnect = True
        with self.assertLogs("test_nuki_lifecycle", level="ERROR"):
            await self.device.disconnect()
        self.assertIs(self.device._client, old)
        old.fail_disconnect = False
        await self.device.disconnect()
        self.assertIsNone(self.device._client)


if __name__ == "__main__":
    unittest.main()
