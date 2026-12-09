#!/usr/bin/env python3
"""Loopback-only viewer for tab reports sent by the dashboard extension."""

import sys

sys.dont_write_bytecode = True

import argparse
import base64
import binascii
import json
import os
import re
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


MAX_BODY_BYTES = 1_000_000
MAX_TABS = 500
MAX_TITLE_LENGTH = 500
MAX_URL_LENGTH = 4096
MAX_SCREENSHOT_BYTES = 8_000_000
MAX_BLOCKED_SITES = 500
MAX_SCENES = 100
MAX_SCENE_NAME_LENGTH = 60


def is_extension_origin(value):
    if not value:
        return False
    origin = urlsplit(value)
    return (
        origin.scheme == "chrome-extension"
        and bool(origin.netloc)
        and not origin.username
        and not origin.password
        and origin.path in ("", "/")
        and not origin.query
        and not origin.fragment
    )


def is_local_viewer_origin(value, port):
    if not value:
        return False
    try:
        origin = urlsplit(value)
        return (
            origin.scheme == "http"
            and origin.hostname in ("127.0.0.1", "localhost")
            and origin.port == port
            and not origin.username
            and not origin.password
            and origin.path in ("", "/")
            and not origin.query
            and not origin.fragment
        )
    except ValueError:
        return False


def validate_tabs(payload):
    if not isinstance(payload, dict) or not isinstance(payload.get("tabs"), list):
        raise ValueError("Expected a JSON object with a tabs list.")
    if len(payload["tabs"]) > MAX_TABS:
        raise ValueError("Too many tabs in report.")

    tabs = []
    for tab in payload["tabs"]:
        if not isinstance(tab, dict):
            raise ValueError("Invalid tab entry.")
        title = tab.get("title", "")
        url = tab.get("url", "")
        if not isinstance(title, str) or not isinstance(url, str):
            raise ValueError("Tab titles and URLs must be strings.")
        if len(title) > MAX_TITLE_LENGTH or len(url) > MAX_URL_LENGTH:
            raise ValueError("Tab title or URL is too long.")
        parsed_url = urlsplit(url)
        if parsed_url.scheme not in ("http", "https") or not parsed_url.netloc:
            raise ValueError("Only HTTP and HTTPS tab URLs are accepted.")
        tabs.append({"title": title, "url": url})
    return tabs


def validate_blocked_sites(payload):
    if not isinstance(payload, dict) or not isinstance(payload.get("blockedSites"), list):
        raise ValueError("Expected a JSON object with a blockedSites list.")
    if len(payload["blockedSites"]) > MAX_BLOCKED_SITES:
        raise ValueError("Too many blocked sites.")

    sites = []
    for site in payload["blockedSites"]:
        if not isinstance(site, str):
            raise ValueError("Blocked-site entries must be strings.")
        value = site.strip()
        if value == "*":
            if "*" not in sites:
                sites.append("*")
            continue
        if value.lower().startswith("file://"):
            parsed = urlsplit(value)
            if parsed.scheme.lower() != "file" or parsed.netloc not in ("", "localhost") or not parsed.path:
                raise ValueError("Enter a valid file URL, such as file:///C:/folder/page.html.")
            normalized = "file://" + parsed.path
            if parsed.query:
                normalized += "?" + parsed.query
            if normalized not in sites:
                sites.append(normalized)
            continue

        parsed = urlsplit(value if "://" in value else "//" + value)
        scheme = parsed.scheme.lower() if "://" in value else ""
        if scheme not in ("", "http", "https", "ftp"):
            raise ValueError("Use an HTTP, HTTPS, FTP, or exact file URL.")
        if not parsed.netloc or parsed.username or parsed.password:
            raise ValueError("Enter a valid website domain or URL.")
        try:
            hostname = parsed.hostname or ""
            port = parsed.port
            hostname = hostname.rstrip(".").lower()
            hostname = hostname.encode("idna").decode("ascii")
        except (UnicodeError, ValueError) as error:
            raise ValueError("Invalid blocked-site domain.") from error
        if (
            not hostname
            or len(hostname) > 253
            or not all(
                re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                for label in hostname.split(".")
            )
        ):
            raise ValueError("Enter a valid website domain, such as example.com.")
        if scheme == "ftp":
            normalized = "ftp://" + hostname + (":" + str(port) if port is not None else "")
        else:
            normalized = hostname
        if normalized not in sites:
            sites.append(normalized)
    return sites


def validate_scenes(scenes):
    if not isinstance(scenes, list) or len(scenes) > MAX_SCENES:
        raise ValueError("Invalid scene list.")
    validated = []
    names = set()
    for scene in scenes:
        if not isinstance(scene, dict):
            raise ValueError("Invalid scene.")
        name = scene.get("name")
        if not isinstance(name, str) or not name.strip() or len(name.strip()) > MAX_SCENE_NAME_LENGTH:
            raise ValueError("Scene names must be 1 to 60 characters.")
        normalized_name = name.strip()
        if normalized_name.casefold() in names:
            raise ValueError("Scene names must be unique.")
        names.add(normalized_name.casefold())
        blocked_sites = validate_blocked_sites({"blockedSites": scene.get("blockedSites")})
        validated.append({"name": normalized_name, "blockedSites": blocked_sites})
    return validated


class ViewerServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, handler):
        super().__init__(address, handler)
        self.tabs = []
        self.last_updated = None
        self.tabs_revision = 0
        self.screenshot = None
        self.screenshot_updated = None
        self.screenshot_revision = 0
        self.screenshot_tab = None
        self.extension_status = {}
        self.data_revision = 0
        self.state_lock = threading.Lock()
        local_app_data = os.environ.get("LOCALAPPDATA")
        data_dir = Path(local_app_data) if local_app_data else Path.home() / "AppData" / "Local"
        self.blocked_sites_file = data_dir / "PersonalDashboard" / "blocked-sites.json"
        self.scenes_file = data_dir / "PersonalDashboard" / "scenes.json"
        if self.blocked_sites_file.exists():
            saved = json.loads(self.blocked_sites_file.read_text(encoding="utf-8"))
            self.blocked_sites = validate_blocked_sites(saved)
        else:
            self.blocked_sites = []
        self.scenes = []
        self.active_scene = None
        if self.scenes_file.exists():
            saved_scenes = json.loads(self.scenes_file.read_text(encoding="utf-8"))
            self.scenes = validate_scenes(saved_scenes.get("scenes", []))
            active = saved_scenes.get("activeScene")
            if active is not None:
                active_name = active.get("name") if isinstance(active, dict) else None
                previous_sites = validate_blocked_sites(
                    {"blockedSites": active.get("previousSites")} if isinstance(active, dict) else {}
                )
                if not any(scene["name"] == active_name for scene in self.scenes):
                    raise ValueError("The active scene is missing from the saved scene list.")
                self.active_scene = {"name": active_name, "previousSites": previous_sites}


class RequestHandler(BaseHTTPRequestHandler):
    server_version = "LocalTabViewer"
    sys_version = ""

    def log_message(self, _format, *_args):
        # Avoid writing request details or user tab data to the console.
        return

    def send_headers(self, status, content_type, extra_headers=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        )
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.end_headers()

    def send_json(self, status, payload, extra_headers=None):
        body = json.dumps(payload).encode("utf-8")
        self.send_headers(
            status,
            "application/json; charset=utf-8",
            {"Content-Length": str(len(body)), **(extra_headers or {})},
        )
        self.wfile.write(body)

    def cors_headers(self):
        origin = self.headers.get("Origin", "")
        if not is_extension_origin(origin):
            return None
        return {
            "Access-Control-Allow-Origin": origin,
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type",
            "Access-Control-Max-Age": "600",
            "Vary": "Origin",
        }

    def do_OPTIONS(self):
        if self.path not in ("/report", "/capture", "/blocked-sites", "/extension-status", "/scenes"):
            self.send_json(404, {"error": "Not found."})
            return
        headers = self.cors_headers()
        if headers is None:
            self.send_json(403, {"error": "Extension origin required."})
            return
        self.send_headers(204, "text/plain; charset=utf-8", headers)

    def do_POST(self):
        if self.path == "/blocked-sites":
            self.save_blocked_sites()
            return
        if self.path == "/scenes":
            self.handle_scenes()
            return
        if self.path == "/extension-status":
            self.save_extension_status()
            return
        if self.path not in ("/report", "/capture"):
            self.send_json(404, {"error": "Not found."})
            return

        headers = self.cors_headers()
        if headers is None:
            self.send_json(403, {"error": "Extension origin required."})
            return

        if self.path == "/capture":
            self.receive_screenshot(headers)
            return

        try:
            content_length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self.send_json(400, {"error": "Invalid Content-Length."}, headers)
            return
        if content_length < 0 or content_length > MAX_BODY_BYTES:
            self.send_json(413, {"error": "Report is too large."}, headers)
            return

        try:
            payload = json.loads(self.rfile.read(content_length))
            tabs = validate_tabs(payload)
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as error:
            self.send_json(400, {"error": str(error)}, headers)
            return

        with self.server.state_lock:
            self.server.tabs = tabs
            self.server.last_updated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            self.server.tabs_revision += 1
            self.server.data_revision += 1
        self.send_json(200, {"ok": True, "count": len(tabs)}, headers)

    def receive_screenshot(self, headers):
        try:
            content_length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self.send_json(400, {"error": "Invalid Content-Length."}, headers)
            return
        if content_length < 0 or content_length > MAX_SCREENSHOT_BYTES * 2:
            self.send_json(413, {"error": "Screenshot is too large."}, headers)
            return

        try:
            payload = json.loads(self.rfile.read(content_length))
            image = payload.get("image") if isinstance(payload, dict) else None
            prefix = "data:image/jpeg;base64,"
            if not isinstance(image, str) or not image.startswith(prefix):
                raise ValueError("Expected a JPEG screenshot.")
            image_bytes = base64.b64decode(image[len(prefix):], validate=True)
            if (
                len(image_bytes) > MAX_SCREENSHOT_BYTES
                or not image_bytes.startswith(b"\xff\xd8")
                or not image_bytes.endswith(b"\xff\xd9")
            ):
                raise ValueError("Invalid or oversized JPEG screenshot.")
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError, binascii.Error) as error:
            self.send_json(400, {"error": str(error)}, headers)
            return

        screenshot_tab = None
        title = payload.get("title", "") if isinstance(payload, dict) else ""
        url = payload.get("url", "") if isinstance(payload, dict) else ""
        if isinstance(title, str) and isinstance(url, str):
            parsed_url = urlsplit(url)
            if parsed_url.scheme in ("http", "https") and parsed_url.netloc:
                screenshot_tab = {"title": title[:MAX_TITLE_LENGTH], "url": url[:MAX_URL_LENGTH]}

        with self.server.state_lock:
            self.server.screenshot = image_bytes
            self.server.screenshot_updated = datetime.now(timezone.utc).strftime(
                "%Y-%m-%d %H:%M:%S UTC"
            )
            self.server.screenshot_tab = screenshot_tab
            self.server.screenshot_revision += 1
        self.send_json(200, {"ok": True}, headers)

    def save_blocked_sites(self):
        expected_origin = "http://127.0.0.1:{}".format(self.server.server_port)
        if self.headers.get("Origin") != expected_origin:
            self.send_json(403, {"error": "Requests must come from the local viewer."})
            return
        try:
            content_length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self.send_json(400, {"error": "Invalid Content-Length."})
            return
        if content_length < 0 or content_length > MAX_BODY_BYTES:
            self.send_json(413, {"error": "Blocked-site list is too large."})
            return
        try:
            payload = json.loads(self.rfile.read(content_length))
            blocked_sites = validate_blocked_sites(payload)
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as error:
            self.send_json(400, {"error": str(error)})
            return

        with self.server.state_lock:
            try:
                self.server.blocked_sites_file.parent.mkdir(parents=True, exist_ok=True)
                temporary_file = self.server.blocked_sites_file.with_suffix(".tmp")
                temporary_file.write_text(
                    json.dumps({"blockedSites": blocked_sites}),
                    encoding="utf-8",
                )
                temporary_file.replace(self.server.blocked_sites_file)
            except OSError:
                self.send_json(500, {"error": "Could not save blocked websites."})
                return
            self.server.blocked_sites = blocked_sites
            self.server.data_revision += 1
        self.send_json(200, {"ok": True, "blockedSites": blocked_sites})

    def persist_blocked_sites(self, blocked_sites):
        self.server.blocked_sites_file.parent.mkdir(parents=True, exist_ok=True)
        temporary_file = self.server.blocked_sites_file.with_suffix(".tmp")
        temporary_file.write_text(
            json.dumps({"blockedSites": blocked_sites}),
            encoding="utf-8",
        )
        temporary_file.replace(self.server.blocked_sites_file)
        self.server.blocked_sites = blocked_sites
        self.server.data_revision += 1

    def persist_scenes(self, scenes, active_scene):
        self.server.scenes_file.parent.mkdir(parents=True, exist_ok=True)
        temporary_file = self.server.scenes_file.with_suffix(".tmp")
        temporary_file.write_text(
            json.dumps({"scenes": scenes, "activeScene": active_scene}),
            encoding="utf-8",
        )
        temporary_file.replace(self.server.scenes_file)
        self.server.scenes = scenes
        self.server.active_scene = active_scene
        self.server.data_revision += 1

    def handle_scenes(self):
        if not is_local_viewer_origin(
            self.headers.get("Origin", ""),
            self.server.server_port,
        ):
            self.send_json(403, {"error": "Requests must come from the local viewer."})
            return
        try:
            content_length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self.send_json(400, {"error": "Invalid Content-Length."})
            return
        if content_length < 0 or content_length > MAX_BODY_BYTES:
            self.send_json(413, {"error": "Scene request is too large."})
            return
        try:
            payload = json.loads(self.rfile.read(content_length))
            if not isinstance(payload, dict):
                raise ValueError("Invalid scene request.")
            action = payload.get("action")
            with self.server.state_lock:
                scenes = list(self.server.scenes)
                active_scene = self.server.active_scene
                blocked_sites = list(self.server.blocked_sites)
                if action == "save":
                    scene = validate_scenes([{
                        "name": payload.get("name"),
                        "blockedSites": payload.get("blockedSites"),
                    }])[0]
                    existing = next(
                        (index for index, item in enumerate(scenes)
                         if item["name"].casefold() == scene["name"].casefold()),
                        None,
                    )
                    if existing is None and len(scenes) >= MAX_SCENES:
                        raise ValueError("The maximum number of saved scenes has been reached.")
                    if existing is None:
                        scenes.append(scene)
                    else:
                        scenes[existing] = scene
                elif action == "delete":
                    name = payload.get("name")
                    if not isinstance(name, str):
                        raise ValueError("Invalid scene name.")
                    if active_scene and active_scene["name"].casefold() == name.casefold():
                        raise ValueError("Unapply the active scene before deleting it.")
                    scenes = [scene for scene in scenes if scene["name"].casefold() != name.casefold()]
                elif action == "apply":
                    name = payload.get("name")
                    scene = next(
                        (item for item in scenes if item["name"].casefold() == str(name).casefold()),
                        None,
                    )
                    if scene is None:
                        raise ValueError("That saved scene no longer exists.")
                    previous_sites = active_scene["previousSites"] if active_scene else blocked_sites
                    active_scene = {"name": scene["name"], "previousSites": previous_sites}
                    blocked_sites = list(scene["blockedSites"])
                    self.persist_blocked_sites(blocked_sites)
                elif action == "unapply":
                    if active_scene is None:
                        raise ValueError("There is no active scene to unapply.")
                    blocked_sites = list(active_scene["previousSites"])
                    self.persist_blocked_sites(blocked_sites)
                    active_scene = None
                else:
                    raise ValueError("Unknown scene action.")
                self.persist_scenes(scenes, active_scene)
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as error:
            self.send_json(400, {"error": str(error)})
            return
        except OSError:
            self.send_json(500, {"error": "Could not save scenes or website rules."})
            return
        self.send_json(200, {
            "ok": True,
            "scenes": scenes,
            "activeScene": active_scene,
            "blockedSites": blocked_sites,
        })

    def save_extension_status(self):
        headers = self.cors_headers()
        if headers is None:
            self.send_json(403, {"error": "Extension origin required."})
            return
        try:
            content_length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self.send_json(400, {"error": "Invalid Content-Length."}, headers)
            return
        if content_length < 0 or content_length > 16_384:
            self.send_json(413, {"error": "Extension status is too large."}, headers)
            return
        try:
            payload = json.loads(self.rfile.read(content_length))
            if not isinstance(payload, dict) or payload.get("status") not in ("applied", "error"):
                raise ValueError("Invalid extension status.")
            domains = payload.get("domains", [])
            if not isinstance(domains, list) or len(domains) > MAX_BLOCKED_SITES:
                raise ValueError("Invalid applied-domain list.")
            domains = validate_blocked_sites({"blockedSites": domains})
            error = payload.get("error", "")
            if not isinstance(error, str):
                raise ValueError("Invalid extension error detail.")
            redirected_tabs = payload.get("redirectedTabs", 0)
            redirect_failures = payload.get("redirectFailures", 0)
            restored_tabs = payload.get("restoredTabs", 0)
            restore_failures = payload.get("restoreFailures", 0)
            if (
                not isinstance(redirected_tabs, int)
                or isinstance(redirected_tabs, bool)
                or redirected_tabs < 0
                or not isinstance(redirect_failures, int)
                or isinstance(redirect_failures, bool)
                or redirect_failures < 0
                or not isinstance(restored_tabs, int)
                or isinstance(restored_tabs, bool)
                or restored_tabs < 0
                or not isinstance(restore_failures, int)
                or isinstance(restore_failures, bool)
                or restore_failures < 0
            ):
                raise ValueError("Invalid blocked-tab navigation counts.")
            status = {
                "status": payload["status"],
                "domains": domains,
                "error": error[:300],
                "redirectedTabs": redirected_tabs,
                "redirectFailures": redirect_failures,
                "restoredTabs": restored_tabs,
                "restoreFailures": restore_failures,
                "checkedAt": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                "extensionId": urlsplit(self.headers.get("Origin", "")).netloc,
            }
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as error:
            self.send_json(400, {"error": str(error)}, headers)
            return
        with self.server.state_lock:
            self.server.extension_status[status["extensionId"]] = status
            self.server.data_revision += 1
        self.send_json(200, {"ok": True}, headers)

    def do_GET(self):
        if self.path == "/scenes":
            with self.server.state_lock:
                scenes = list(self.server.scenes)
                active_scene = self.server.active_scene
            self.send_json(200, {"scenes": scenes, "activeScene": active_scene})
            return

        if self.path == "/blocked-sites":
            origin = self.headers.get("Origin", "")
            if origin and not is_extension_origin(origin):
                self.send_json(403, {"error": "Origin not allowed."})
                return
            headers = self.cors_headers() if origin else {}
            with self.server.state_lock:
                blocked_sites = list(self.server.blocked_sites)
            self.send_json(200, {"blockedSites": blocked_sites}, headers)
            return

        if urlsplit(self.path).path == "/data":
            query = parse_qs(urlsplit(self.path).query)
            with self.server.state_lock:
                revision = self.server.data_revision
                screenshot_revision = self.server.screenshot_revision
                since = query.get("since", [])
                screenshot_since = query.get("screenshotSince", [])
                data_unchanged = len(since) == 1 and since[0].isdigit() and int(since[0]) == revision
                has_screenshot_revision = (
                    len(screenshot_since) == 1
                    and screenshot_since[0].isdigit()
                )
                screenshot_unchanged = (
                    has_screenshot_revision and int(screenshot_since[0]) == screenshot_revision
                )
                if data_unchanged and has_screenshot_revision and screenshot_unchanged:
                    self.send_headers(
                        304,
                        "application/json; charset=utf-8",
                        {"Content-Length": "0", "ETag": '"{}"'.format(revision)},
                    )
                    return
                if data_unchanged and has_screenshot_revision and not screenshot_unchanged:
                    body = json.dumps({
                        "screenshotOnly": True,
                        "screenshotUpdated": self.server.screenshot_updated,
                        "screenshotRevision": screenshot_revision,
                        "screenshotTab": self.server.screenshot_tab,
                        "dataRevision": revision,
                    }).encode("utf-8")
                    self.send_headers(
                        200,
                        "application/json; charset=utf-8",
                        {"Content-Length": str(len(body))},
                    )
                    self.wfile.write(body)
                    return
                body = json.dumps({
                    "tabs": self.server.tabs,
                    "lastUpdated": self.server.last_updated,
                    "tabsRevision": self.server.tabs_revision,
                    "screenshotUpdated": self.server.screenshot_updated,
                    "screenshotRevision": self.server.screenshot_revision,
                    "screenshotTab": self.server.screenshot_tab,
                    "extensionStatus": list(self.server.extension_status.values()),
                    "dataRevision": self.server.data_revision,
                    "blockedSites": self.server.blocked_sites,
                    "scenes": self.server.scenes,
                    "activeScene": self.server.active_scene,
                }).encode("utf-8")
            self.send_headers(
                200,
                "application/json; charset=utf-8",
                {"Content-Length": str(len(body))},
            )
            self.wfile.write(body)
            return

        if self.path.startswith("/latest-screenshot"):
            if not self.server.screenshot:
                self.send_json(404, {"error": "No screenshot yet."})
                return
            self.send_headers(
                200,
                "image/jpeg",
                {"Content-Length": str(len(self.server.screenshot))},
            )
            self.wfile.write(self.server.screenshot)
            return

        if self.path not in ("/", "/index.html"):
            self.send_json(404, {"error": "Not found."})
            return

        page = Path(__file__).with_name("viewer.html").read_bytes()
        self.send_headers(
            200,
            "text/html; charset=utf-8",
            {"Content-Length": str(len(page))},
        )
        self.wfile.write(page)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765, help="Local web port (default: 8765)")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")

    server = ViewerServer(("127.0.0.1", args.port), RequestHandler)
    viewer_url = "http://127.0.0.1:{}/".format(args.port)
    print("Tab viewer: {}".format(viewer_url))
    print("Extension report endpoint: http://127.0.0.1:{}/report".format(args.port))
    print("No API key is required. Reports stay in memory and the server binds to localhost only.")
    print("Blocked websites are stored locally between viewer restarts.")
    print("Open the viewer URL above in your browser. Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping tab viewer.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
