"""Локальная имитация одного метода API VirusTotal для самопроверки."""

import json
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread


DEMO_KEY = "local-demo-only"
MD5 = "44d88612fea8a8f36de82e1278abb02f"


class ReportHandler(BaseHTTPRequestHandler):
    def send_json(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.headers.get("x-apikey") != DEMO_KEY:
            self.send_json(401, {"error": {"code": "AuthenticationRequiredError"}})
        elif self.path != f"/api/v3/files/{MD5}":
            self.send_json(404, {"error": {"code": "NotFoundError"}})
        else:
            # Условные числа для упражнения. Поле meta отмечает источник.
            self.send_json(200, {
                "meta": {"source": "local_mock", "simulated": True},
                "data": {
                    "type": "file",
                    "attributes": {
                        "md5": MD5,
                        "last_analysis_stats": {
                            "malicious": 8,
                            "suspicious": 1,
                            "harmless": 0,
                            "undetected": 3,
                        },
                    },
                },
            })

    def log_message(self, format, *args):
        # Скрываем служебный журнал HTTP в консоли студента.
        pass


@contextmanager
def mock_api():
    """Открываем свободный порт только на этом компьютере на время запроса."""
    with HTTPServer(("127.0.0.1", 0), ReportHandler) as server:
        worker = Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        worker.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}/api/v3"
        finally:
            server.shutdown()
            worker.join()
