"""Local HTTP service shared by the Python SDK and packaged EXE tests."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading

import pytest


@pytest.fixture
def endpoint(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "test-only")
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    release = threading.Event()
    requests = []
    responses = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            requests.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            status = responses.pop(0) if responses else 500
            if status == "hang":
                release.wait(10)
                return
            if status == "drop":
                self.close_connection = True
                return
            content = {"security_score": 98, "vulnerabilities": [], "recommendations": ["ok"]}
            body = {"choices": [{"index": 0, "message": {"role": "assistant", "content": json.dumps(content)},
                                 "finish_reason": "stop"}], "model": "test", "id": "test",
                    "object": "chat.completion", "created": 1}
            if status != 200:
                body = {"error": {"message": "private upstream response"}}
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Retry-After", "0.05")
            self.end_headers()
            self.wfile.write(json.dumps(body).encode())

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/v1", requests, responses
        finally:
            release.set()
            server.shutdown()
            thread.join(2)
