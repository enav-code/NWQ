import base64
import binascii
import hmac
import json
import os
import re
import secrets
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from flask import Flask, Response, jsonify, render_template, request, send_file


MAX_BODY_BYTES = 17_000_000
MAX_TABS = 500
MAX_TITLE_LENGTH = 500
MAX_URL_LENGTH = 4096
MAX_SCREENSHOT_BYTES = 8_000_000
MAX_BLOCKED_SITES = 500
MAX_SCENES = 100
MAX_SCENE_NAME_LENGTH = 60
MAX_SCENE_OPEN_URLS = 20
MAX_ANNOUNCEMENT_LENGTH = 1000
MAX_TAB_LIMIT = 100
MAX_PAIRED_DEVICES = 20
MAX_PENDING_COMMANDS = 20
MAX_COMMAND_RESULTS = 20
MAX_TIMELINE_ENTRIES = 200
COMMAND_TTL_SECONDS = 10 * 60
PAIRING_REQUEST_TTL_SECONDS = 7 * 24 * 60 * 60
STATE_LOCK = threading.RLock()


def _configured_secret(name):
    value = os.environ.get(name, "")
    if not value or value.startswith("REPLACE_WITH_"):
        raise RuntimeError(f"Configure {name} in your PythonAnywhere WSGI file.")
    return value


def _is_extension_origin(origin):
    if not origin:
        return False
    parsed = urlsplit(origin)
    return (
        parsed.scheme == "chrome-extension"
        and bool(parsed.netloc)
        and not parsed.username
        and not parsed.password
        and parsed.path in ("", "/")
        and not parsed.query
        and not parsed.fragment
    )


def _validate_tabs(payload):
    if not isinstance(payload, dict) or not isinstance(payload.get("tabs"), list):
        raise ValueError("Expected an object containing a tabs list.")
    if len(payload["tabs"]) > MAX_TABS:
        raise ValueError("Too many tabs.")

    tabs = []
    tab_ids = set()
    for tab in payload["tabs"]:
        if not isinstance(tab, dict):
            raise ValueError("Invalid tab entry.")
        title = tab.get("title", "")
        url = tab.get("url", "")
        if not isinstance(title, str) or not isinstance(url, str):
            raise ValueError("Tab titles and URLs must be strings.")
        if len(title) > MAX_TITLE_LENGTH or len(url) > MAX_URL_LENGTH:
            raise ValueError("Tab title or URL is too long.")
        parsed = urlsplit(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("Only HTTP and HTTPS tabs are accepted.")
        entry = {"title": title, "url": url}
        tab_id = tab.get("tabId")
        if tab_id is not None:
            if type(tab_id) is not int or tab_id < 0 or tab_id in tab_ids:
                raise ValueError("Tab IDs must be unique non-negative integers.")
            tab_ids.add(tab_id)
            entry["tabId"] = tab_id
        tabs.append(entry)
    return tabs


def _validate_active_tab(value, tabs):
    if value is None:
        return None
    if not isinstance(value, dict) or type(value.get("tabId")) is not int:
        raise ValueError("Invalid active-tab report.")
    active_tab = next(
        (tab for tab in tabs if tab.get("tabId") == value["tabId"]),
        None,
    )
    if active_tab is None:
        raise ValueError("The active tab must be present in the reported tab list.")
    return active_tab


def _parse_timestamp(value):
    if not isinstance(value, str):
        return None
    try:
        timestamp = datetime.fromisoformat(value)
    except ValueError:
        return None
    return timestamp.replace(tzinfo=timezone.utc) if timestamp.tzinfo is None else timestamp


def _close_active_visit(device, now):
    current = device.get("currentVisit")
    if not isinstance(current, dict):
        device["currentVisit"] = None
        return
    started_at = _parse_timestamp(current.get("startedAt"))
    last_observed_at = _parse_timestamp(current.get("lastObservedAt"))
    if started_at is None or last_observed_at is None:
        device["currentVisit"] = None
        return
    end = now if (now - last_observed_at).total_seconds() <= 60 else last_observed_at
    duration = max(0, int((end - started_at).total_seconds()))
    timeline = device.get("timeline", [])
    if not isinstance(timeline, list):
        timeline = []
    timeline.append({
        "tabId": current.get("tabId"),
        "title": current.get("title", ""),
        "url": current.get("url", ""),
        "startedAt": started_at.isoformat(),
        "endedAt": end.isoformat(),
        "durationSeconds": duration,
        "isCurrent": False,
    })
    device["timeline"] = timeline[-MAX_TIMELINE_ENTRIES:]
    device["currentVisit"] = None


def _record_active_visit(device, active_tab, now):
    current = device.get("currentVisit")
    if isinstance(current, dict):
        last_observed_at = _parse_timestamp(current.get("lastObservedAt"))
        same_visit = (
            active_tab is not None
            and current.get("tabId") == active_tab["tabId"]
            and current.get("url") == active_tab["url"]
            and last_observed_at is not None
            and (now - last_observed_at).total_seconds() <= 60
        )
        if same_visit:
            current["title"] = active_tab["title"]
            current["lastObservedAt"] = now.isoformat()
            return
        _close_active_visit(device, now)

    if active_tab is None:
        return
    device["currentVisit"] = {
        "tabId": active_tab["tabId"],
        "title": active_tab["title"],
        "url": active_tab["url"],
        "startedAt": now.isoformat(),
        "lastObservedAt": now.isoformat(),
    }


def _validate_blocked_sites(payload):
    if not isinstance(payload, dict) or not isinstance(payload.get("blockedSites"), list):
        raise ValueError("Expected an object containing a blockedSites list.")
    if len(payload["blockedSites"]) > MAX_BLOCKED_SITES:
        raise ValueError("Too many blocked sites.")

    sites = []
    for raw_site in payload["blockedSites"]:
        if not isinstance(raw_site, str):
            raise ValueError("Blocked-site entries must be strings.")
        value = raw_site.strip()
        if value == "*":
            if "*" not in sites:
                sites.append("*")
            continue
        if value.lower().startswith("file://"):
            parsed = urlsplit(value)
            if parsed.scheme.lower() != "file" or parsed.netloc not in ("", "localhost") or not parsed.path:
                raise ValueError("Enter a valid exact file URL.")
            normalized = "file://" + parsed.path
            if parsed.query:
                normalized += "?" + parsed.query
        else:
            parsed = urlsplit(value if "://" in value else "//" + value)
            scheme = parsed.scheme.lower() if "://" in value else ""
            if scheme not in ("", "http", "https", "ftp") or not parsed.netloc:
                raise ValueError("Use an HTTP, HTTPS, FTP, or exact file URL.")
            if parsed.username or parsed.password:
                raise ValueError("Credentials are not allowed in website rules.")
            try:
                hostname = (parsed.hostname or "").rstrip(".").lower().encode("idna").decode("ascii")
                port = parsed.port
            except (UnicodeError, ValueError) as error:
                raise ValueError("Invalid blocked-site domain.") from error
            labels = hostname.split(".")
            if (
                not hostname
                or len(hostname) > 253
                or not all(
                    re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                    for label in labels
                )
            ):
                raise ValueError("Enter a valid website domain.")
            normalized = (
                "ftp://" + hostname + (":" + str(port) if port is not None else "")
                if scheme == "ftp"
                else hostname
            )
        if normalized not in sites:
            sites.append(normalized)
    return sites


def _validate_scenes(scenes):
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
        name = name.strip()
        if name.casefold() in names:
            raise ValueError("Scene names must be unique.")
        names.add(name.casefold())
        raw_urls = scene.get("openUrls", [])
        if not isinstance(raw_urls, list) or len(raw_urls) > MAX_SCENE_OPEN_URLS:
            raise ValueError(f"Scenes may open up to {MAX_SCENE_OPEN_URLS} URLs.")
        open_urls = []
        for raw_url in raw_urls:
            url = _validate_open_url(raw_url)
            if url not in open_urls:
                open_urls.append(url)
        validated.append({
            "name": name,
            "blockedSites": _validate_blocked_sites(
                {"blockedSites": scene.get("blockedSites")}
            ),
            "openUrls": open_urls,
        })
    return validated


def _validate_open_url(value):
    if not isinstance(value, str):
        raise ValueError("Scene URLs must be HTTP or HTTPS URLs.")
    value = value.strip()
    if not value or len(value) > MAX_URL_LENGTH:
        raise ValueError("Scene URLs must be HTTP or HTTPS URLs under 4096 characters.")
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as error:
        raise ValueError("Enter a valid HTTP or HTTPS URL.") from error
    if (
        parsed.scheme not in ("http", "https")
        or not hostname
        or parsed.username
        or parsed.password
        or (port is not None and not 0 <= port <= 65535)
    ):
        raise ValueError("Only credential-free HTTP and HTTPS URLs can be opened.")
    return value


def _queue_scene_urls(device, urls, now):
    pending, _ = _prune_expired_commands(device, now)
    if len(pending) + len(urls) > MAX_PENDING_COMMANDS:
        raise ValueError("A paired device has too many pending commands to start this scene.")
    for url in urls:
        pending.append({
            "id": str(uuid.uuid4()),
            "action": "open_tab",
            "url": url,
            "createdAt": datetime.now(timezone.utc).isoformat(),
            "expiresAt": now + COMMAND_TTL_SECONDS,
        })
    device["commands"] = pending
    return len(urls)


def _prune_expired_commands(device, now):
    commands = device.get("commands", [])
    if not isinstance(commands, list):
        commands = []
    pending = []
    expired = []
    for command in commands:
        if not isinstance(command, dict):
            continue
        expires_at = command.get("expiresAt")
        if isinstance(expires_at, (int, float)) and expires_at > now:
            pending.append(command)
        else:
            expired.append(command)
    if expired:
        previous_results = device.get("commandResults", [])
        if not isinstance(previous_results, list):
            previous_results = []
        expired_results = [
            {
                "id": command.get("id", ""),
                "action": command.get("action", "command"),
                "status": "error",
                "error": "Command expired before the extension checked in.",
                "updatedAt": datetime.now(timezone.utc).isoformat(),
            }
            for command in expired
            if isinstance(command.get("id"), str)
        ]
        device["commandResults"] = (previous_results + expired_results)[-MAX_COMMAND_RESULTS:]
    device["commands"] = pending
    return pending, len(pending) != len(commands)


def create_app():
    app_dir = Path(__file__).resolve().parent
    template_dir = next(
        (
            candidate
            for candidate in (
                app_dir,
                app_dir / "pythonanywhere",
                app_dir / "templates",
            )
            if (candidate / "index.html").is_file()
        ),
        None,
    )
    if template_dir is None:
        raise FileNotFoundError(
            "index.html was not found. Put it beside app.py, in pythonanywhere/, "
            "or in templates/."
        )

    app = Flask(__name__, template_folder=str(template_dir))
    app.config["MAX_CONTENT_LENGTH"] = MAX_BODY_BYTES
    app.config["DATA_DIR"] = Path(
        os.environ.get("DASHBOARD_DATA_DIR", Path(__file__).with_name("instance"))
    )

    def require_viewer_auth():
        expected_user = _configured_secret("DASHBOARD_VIEWER_USER")
        expected_password = _configured_secret("DASHBOARD_VIEWER_PASSWORD")
        credentials = request.authorization
        valid = (
            credentials is not None
            and credentials.type.lower() == "basic"
            and hmac.compare_digest(credentials.username or "", expected_user)
            and hmac.compare_digest(credentials.password or "", expected_password)
        )
        if not valid:
            return Response(
                "Authentication required.",
                401,
                {"WWW-Authenticate": 'Basic realm="Personal Dashboard", charset="UTF-8"'},
            )
        return None

    def require_api_auth():
        provided = request.headers.get("Authorization", "")
        scheme, _, token = provided.partition(" ")
        if scheme.lower() != "bearer" or not token:
            return jsonify(error="Unauthorized."), 401
        try:
            with STATE_LOCK:
                state = load_state()
                devices = state.get("devices", [])
                if any(
                    device.get("status") == "approved"
                    and device.get("token")
                    and hmac.compare_digest(token, device["token"])
                    for device in devices
                ):
                    return None
        except (OSError, ValueError, TypeError):
            app.logger.exception("Could not verify extension credentials.")
            return jsonify(error="Could not verify extension credentials."), 500
        return jsonify(error="Unauthorized."), 401

    def authenticated_device(state):
        provided = request.headers.get("Authorization", "")
        scheme, _, token = provided.partition(" ")
        if scheme.lower() != "bearer" or not token:
            return None
        for device in state.get("devices", []):
            if (
                device.get("status") == "approved"
                and device.get("token")
                and hmac.compare_digest(token, device["token"])
            ):
                return device
        return None

    def require_viewer_write_origin():
        origin = request.headers.get("Origin", "")
        parsed = urlsplit(origin)
        if parsed.scheme != "https" or parsed.netloc != request.host:
            return jsonify(error="Website-rule changes must come from this HTTPS viewer."), 403
        return None

    def data_path():
        return app.config["DATA_DIR"] / "state.json"

    def screenshot_path():
        return app.config["DATA_DIR"] / "latest.jpg"

    def ensure_data_directory():
        directory = app.config["DATA_DIR"]
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(directory, 0o700)
        return directory

    def load_state():
        defaults = {
            "tabs": [],
            "lastUpdated": None,
            "screenshotUpdated": None,
            "screenshotTab": None,
            "extensionStatus": [],
            "blockedSites": [],
            "scenes": [],
            "activeScene": None,
            "rulesRevision": 0,
            "appliedRulesRevision": 0,
            "rulesUpdated": None,
            "devices": [],
        }
        path = data_path()
        if not path.exists():
            return defaults
        try:
            state = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            app.logger.error("Could not read dashboard state: %s", error.__class__.__name__)
            raise
        if not isinstance(state, dict):
            raise ValueError("Saved dashboard state is invalid.")
        defaults.update(state)
        raw_devices = defaults.get("devices")
        defaults["devices"] = (
            [device for device in raw_devices if isinstance(device, dict)]
            if isinstance(raw_devices, list)
            else []
        )
        return defaults

    def save_state(state):
        directory = ensure_data_directory()
        temporary = data_path().with_suffix(".tmp")
        descriptor = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
            0o600,
        )
        with os.fdopen(descriptor, "w", encoding="utf-8") as state_file:
            json.dump(state, state_file)
        os.replace(temporary, data_path())
        os.chmod(data_path(), 0o600)

    @app.after_request
    def security_and_extension_cors(response):
        origin = request.headers.get("Origin", "")
        if _is_extension_origin(origin):
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
            response.headers["Access-Control-Allow-Headers"] = (
                "Authorization, Content-Type, X-Extension-Pairing"
            )
            response.headers["Access-Control-Max-Age"] = "600"
            response.headers["Vary"] = "Origin"
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/")
    def index():
        auth_error = require_viewer_auth()
        if auth_error:
            return auth_error
        return render_template("index.html")

    @app.get("/data")
    def get_data():
        auth_error = require_viewer_auth()
        if auth_error:
            return auth_error
        try:
            with STATE_LOCK:
                state = load_state()
            public_state = dict(state)
            device_tabs = []
            public_state["devices"] = [
                {
                    key: value
                    for key, value in device.items()
                    if key not in ("token", "commands", "tabs", "timeline", "currentVisit")
                }
                for device in state["devices"]
            ]
            for device in state["devices"]:
                if device.get("status") != "approved" or not isinstance(device.get("tabs"), list):
                    continue
                device_tabs.extend(
                    {
                        **tab,
                        "deviceId": device.get("deviceId", ""),
                        "deviceName": device.get("name", "Personal Dashboard extension"),
                    }
                    for tab in device["tabs"]
                    if isinstance(tab, dict)
                )
            public_state["tabs"] = device_tabs or state["tabs"]
            now = datetime.now(timezone.utc)
            timeline = []
            for device in state["devices"]:
                if device.get("status") != "approved":
                    continue
                device_name = device.get("name", "Personal Dashboard extension")
                visits = device.get("timeline", [])
                if isinstance(visits, list):
                    timeline.extend(
                        {
                            **visit,
                            "deviceId": device.get("deviceId", ""),
                            "deviceName": device_name,
                            "isCurrent": False,
                        }
                        for visit in visits
                        if isinstance(visit, dict) and isinstance(visit.get("startedAt"), str)
                    )
                current = device.get("currentVisit")
                if not isinstance(current, dict):
                    continue
                started_at = _parse_timestamp(current.get("startedAt"))
                last_observed_at = _parse_timestamp(current.get("lastObservedAt"))
                if started_at is None or last_observed_at is None:
                    continue
                is_current = (now - last_observed_at).total_seconds() <= 60
                end = now if is_current else last_observed_at
                timeline.append({
                    "tabId": current.get("tabId"),
                    "title": current.get("title", ""),
                    "url": current.get("url", ""),
                    "startedAt": started_at.isoformat(),
                    "endedAt": None if is_current else end.isoformat(),
                    "durationSeconds": max(0, int((end - started_at).total_seconds())),
                    "isCurrent": is_current,
                    "deviceId": device.get("deviceId", ""),
                    "deviceName": device_name,
                })
            public_state["timeline"] = sorted(
                timeline,
                key=lambda visit: visit.get("startedAt", ""),
                reverse=True,
            )[:MAX_TIMELINE_ENTRIES * MAX_PAIRED_DEVICES]
            return jsonify(public_state)
        except (OSError, ValueError):
            return jsonify(error="Could not read saved dashboard data."), 500

    @app.route("/blocked-sites", methods=["GET", "POST"])
    def blocked_sites():
        auth_error = require_viewer_auth()
        if auth_error:
            return auth_error
        if request.method == "POST":
            origin_error = require_viewer_write_origin()
            if origin_error:
                return origin_error
        try:
            with STATE_LOCK:
                state = load_state()
                if request.method == "GET":
                    return jsonify({
                        "blockedSites": state["blockedSites"],
                        "rulesRevision": state["rulesRevision"],
                    })
                payload = request.get_json(silent=True)
                sites = _validate_blocked_sites(payload)
                state["blockedSites"] = sites
                state["rulesRevision"] += 1
                state["rulesUpdated"] = datetime.now(timezone.utc).isoformat()
                save_state(state)
            return jsonify({
                "ok": True,
                "blockedSites": sites,
                "rulesRevision": state["rulesRevision"],
            })
        except ValueError as error:
            return jsonify(error=str(error)), 400
        except (OSError, ValueError):
            return jsonify(error="Could not save website rules."), 500

    @app.route("/scenes", methods=["GET", "POST"])
    def scenes():
        auth_error = require_viewer_auth()
        if auth_error:
            return auth_error
        if request.method == "POST":
            origin_error = require_viewer_write_origin()
            if origin_error:
                return origin_error
        try:
            with STATE_LOCK:
                state = load_state()
                if request.method == "GET":
                    return jsonify({
                        "scenes": state["scenes"],
                        "activeScene": state["activeScene"],
                    })
                payload = request.get_json(silent=True)
                if not isinstance(payload, dict):
                    raise ValueError("Invalid scene request.")
                action = payload.get("action")
                saved_scenes = list(state["scenes"])
                active_scene = state["activeScene"]
                blocked_sites = list(state["blockedSites"])
                rules_changed = False
                queued_tabs = 0
                if action == "save":
                    scene = _validate_scenes([{
                        "name": payload.get("name"),
                        "blockedSites": payload.get("blockedSites"),
                        "openUrls": payload.get("openUrls", []),
                    }])[0]
                    existing = next(
                        (index for index, item in enumerate(saved_scenes)
                         if item["name"].casefold() == scene["name"].casefold()),
                        None,
                    )
                    if existing is None and len(saved_scenes) >= MAX_SCENES:
                        raise ValueError("The maximum number of saved scenes has been reached.")
                    if existing is None:
                        saved_scenes.append(scene)
                    else:
                        saved_scenes[existing] = scene
                elif action == "delete":
                    name = payload.get("name")
                    if not isinstance(name, str):
                        raise ValueError("Invalid scene name.")
                    if active_scene and active_scene["name"].casefold() == name.casefold():
                        raise ValueError("Unapply the active scene before deleting it.")
                    saved_scenes = [
                        scene for scene in saved_scenes
                        if scene["name"].casefold() != name.casefold()
                    ]
                elif action == "apply":
                    name = payload.get("name")
                    scene = next(
                        (item for item in saved_scenes
                         if item["name"].casefold() == str(name).casefold()),
                        None,
                    )
                    if scene is None:
                        raise ValueError("That saved scene no longer exists.")
                    previous_sites = (
                        active_scene["previousSites"] if active_scene else blocked_sites
                    )
                    starts_scene = (
                        active_scene is None
                        or active_scene.get("name", "").casefold() != scene["name"].casefold()
                    )
                    active_scene = {"name": scene["name"], "previousSites": previous_sites}
                    blocked_sites = list(scene["blockedSites"])
                    rules_changed = True
                    if starts_scene and scene.get("openUrls"):
                        now = time.time()
                        for device in state["devices"]:
                            if device.get("status") == "approved":
                                queued_tabs += _queue_scene_urls(device, scene["openUrls"], now)
                elif action == "unapply":
                    if active_scene is None:
                        raise ValueError("There is no active scene to unapply.")
                    blocked_sites = list(active_scene["previousSites"])
                    active_scene = None
                    rules_changed = True
                else:
                    raise ValueError("Unknown scene action.")
                state["scenes"] = saved_scenes
                state["activeScene"] = active_scene
                if rules_changed:
                    state["blockedSites"] = blocked_sites
                    state["rulesRevision"] += 1
                    state["rulesUpdated"] = datetime.now(timezone.utc).isoformat()
                save_state(state)
            return jsonify({
                "ok": True,
                "scenes": saved_scenes,
                "activeScene": active_scene,
                "blockedSites": blocked_sites,
                "rulesRevision": state["rulesRevision"],
                "queuedTabs": queued_tabs,
            })
        except ValueError as error:
            return jsonify(error=str(error)), 400
        except OSError:
            return jsonify(error="Could not save scenes or website rules."), 500

    @app.route("/extension/policy", methods=["GET", "OPTIONS"])
    def extension_policy():
        if request.method == "OPTIONS":
            if not _is_extension_origin(request.headers.get("Origin", "")):
                return jsonify(error="Extension origin required."), 403
            return "", 204
        auth_error = require_api_auth()
        if auth_error:
            return auth_error
        try:
            with STATE_LOCK:
                state = load_state()
                device = authenticated_device(state)
                if device is None:
                    return jsonify(error="Unauthorized."), 401
                pending, commands_changed = _prune_expired_commands(device, time.time())
                if commands_changed:
                    save_state(state)
            return jsonify({
                "blockedSites": state["blockedSites"],
                "rulesRevision": state["rulesRevision"],
                "commands": pending,
            })
        except (OSError, ValueError):
            return jsonify(error="Could not read remote website rules."), 500

    @app.route("/extension/commands/ack", methods=["POST", "OPTIONS"])
    def acknowledge_commands():
        if request.method == "OPTIONS":
            if not _is_extension_origin(request.headers.get("Origin", "")):
                return jsonify(error="Extension origin required."), 403
            return "", 204
        auth_error = require_api_auth()
        if auth_error:
            return auth_error
        payload = request.get_json(silent=True)
        results = payload.get("results") if isinstance(payload, dict) else None
        if not isinstance(results, list) or len(results) > MAX_PENDING_COMMANDS:
            return jsonify(error="Invalid command results."), 400
        validated = []
        for result in results:
            if not isinstance(result, dict):
                return jsonify(error="Invalid command result."), 400
            try:
                command_id = str(uuid.UUID(result.get("id", "")))
            except (ValueError, AttributeError, TypeError):
                return jsonify(error="Invalid command ID."), 400
            status = result.get("status")
            if status not in ("done", "error"):
                return jsonify(error="Invalid command status."), 400
            error = result.get("error", "")
            if not isinstance(error, str):
                return jsonify(error="Invalid command error."), 400
            validated.append({
                "id": command_id,
                "status": status,
                "error": error[:300],
            })

        try:
            with STATE_LOCK:
                state = load_state()
                device = authenticated_device(state)
                if device is None:
                    return jsonify(error="Unauthorized."), 401
                commands = device.get("commands", [])
                if not isinstance(commands, list):
                    commands = []
                result_by_id = {result["id"]: result for result in validated}
                completed = []
                remaining = []
                for command in commands:
                    result = result_by_id.get(command.get("id")) if isinstance(command, dict) else None
                    if result is None:
                        remaining.append(command)
                    else:
                        if command.get("action") == "set_tab_limit" and result["status"] == "done":
                            device["maxTabs"] = command.get("maxTabs", 0)
                        completed.append({
                            **result,
                            "action": command.get("action", "command"),
                            **({"maxTabs": command["maxTabs"]} if "maxTabs" in command else {}),
                            "updatedAt": datetime.now(timezone.utc).isoformat(),
                        })
                device["commands"] = remaining
                previous_results = device.get("commandResults", [])
                if not isinstance(previous_results, list):
                    previous_results = []
                device["commandResults"] = (previous_results + completed)[-MAX_COMMAND_RESULTS:]
                save_state(state)
        except (OSError, ValueError):
            return jsonify(error="Could not save command results."), 500
        return jsonify({"ok": True})

    @app.route("/extension/devices/<device_id>/commands", methods=["POST"])
    def queue_device_command(device_id):
        auth_error = require_viewer_auth()
        if auth_error:
            return auth_error
        origin_error = require_viewer_write_origin()
        if origin_error:
            return origin_error
        try:
            device_id = str(uuid.UUID(device_id))
        except (ValueError, AttributeError):
            return jsonify(error="Invalid device ID."), 400
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify(error="Expected a command object."), 400
        action = payload.get("action")
        command = {"id": str(uuid.uuid4()), "action": action}
        if action == "open_tab":
            try:
                command["url"] = _validate_open_url(payload.get("url"))
            except ValueError as error:
                return jsonify(error=str(error)), 400
        elif action == "close_tab":
            tab_id = payload.get("tabId")
            url = payload.get("url")
            if type(tab_id) is not int or tab_id < 0 or not isinstance(url, str):
                return jsonify(error="Select a currently reported web tab to close."), 400
            command["tabId"] = tab_id
            command["url"] = url
        elif action == "announce":
            text = payload.get("text")
            if not isinstance(text, str) or not text.strip() or len(text) > MAX_ANNOUNCEMENT_LENGTH:
                return jsonify(error=f"Announcements must be 1 to {MAX_ANNOUNCEMENT_LENGTH} characters."), 400
            command["text"] = text.strip()
        elif action == "set_tab_limit":
            max_tabs = payload.get("maxTabs")
            if type(max_tabs) is not int or not 0 <= max_tabs <= MAX_TAB_LIMIT:
                return jsonify(error=f"Tab limits must be 0 to {MAX_TAB_LIMIT}; 0 disables the limit."), 400
            command["maxTabs"] = max_tabs
        else:
            return jsonify(error="Unknown tab command."), 400

        try:
            with STATE_LOCK:
                state = load_state()
                device = next(
                    (item for item in state["devices"] if item.get("deviceId") == device_id),
                    None,
                )
                if device is None or device.get("status") != "approved":
                    return jsonify(error="The selected extension is not approved."), 403
                device_tabs = device.get("tabs", [])
                if not isinstance(device_tabs, list):
                    device_tabs = []
                if action == "close_tab" and not any(
                    tab.get("tabId") == command["tabId"] and tab.get("url") == command["url"]
                    for tab in device_tabs
                    if isinstance(tab, dict)
                ):
                    return jsonify(error="That tab is no longer reported by this device. Refresh and try again."), 409
                now = time.time()
                pending, _ = _prune_expired_commands(device, now)
                if len(pending) >= MAX_PENDING_COMMANDS:
                    return jsonify(error="Too many pending commands for this device."), 429
                command["createdAt"] = datetime.now(timezone.utc).isoformat()
                command["expiresAt"] = now + COMMAND_TTL_SECONDS
                pending.append(command)
                device["commands"] = pending
                save_state(state)
        except (OSError, ValueError):
            return jsonify(error="Could not queue the tab command."), 500
        return jsonify({"ok": True, "commandId": command["id"]}), 202

    @app.route("/extension/policy/ack", methods=["POST", "OPTIONS"])
    def extension_policy_ack():
        if request.method == "OPTIONS":
            if not _is_extension_origin(request.headers.get("Origin", "")):
                return jsonify(error="Extension origin required."), 403
            return "", 204
        auth_error = require_api_auth()
        if auth_error:
            return auth_error
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict) or payload.get("status") not in ("applied", "error"):
            return jsonify(error="Invalid rule status report."), 400
        with STATE_LOCK:
            try:
                state = load_state()
                device = authenticated_device(state)
                state["appliedRulesRevision"] = min(
                    max(0, int(payload.get("rulesRevision", 0))),
                    state["rulesRevision"],
                )
                status = {
                    "status": payload["status"],
                    "error": str(payload.get("error", ""))[:500],
                    "domains": _validate_blocked_sites({
                        "blockedSites": payload.get("blockedSites", [])
                    }),
                    "checkedAt": datetime.now(timezone.utc).isoformat(),
                }
                if device:
                    device["error"] = status["error"]
                    device["checkedAt"] = status["checkedAt"]
                    device["lastSeen"] = status["checkedAt"]
                    device["appliedRulesRevision"] = min(
                        max(0, int(payload.get("rulesRevision", 0))),
                        state["rulesRevision"],
                    )
                    device["status"] = "approved"
                    device["ruleStatus"] = payload["status"]
                state["extensionStatus"] = [status]
                save_state(state)
            except (OSError, ValueError, TypeError):
                return jsonify(error="Could not save extension rule status."), 500
        return jsonify({"ok": True})

    @app.route("/extension/pair/request", methods=["POST", "OPTIONS"])
    def pair_request():
        if request.method == "OPTIONS":
            if not _is_extension_origin(request.headers.get("Origin", "")):
                return jsonify(error="Extension origin required."), 403
            return "", 204
        if not _is_extension_origin(request.headers.get("Origin", "")):
            return jsonify(error="Extension origin required."), 403
        payload = request.get_json(silent=True)
        try:
            if not isinstance(payload, dict):
                raise ValueError("Invalid pairing request.")
            device_id = str(uuid.UUID(payload.get("deviceId", "")))
            name = payload.get("name", "Personal Dashboard extension")
            if not isinstance(name, str) or not name.strip() or len(name.strip()) > 80:
                raise ValueError("Invalid device name.")
            with STATE_LOCK:
                state = load_state()
                devices = state["devices"]
                cutoff = datetime.now(timezone.utc).timestamp() - PAIRING_REQUEST_TTL_SECONDS
                retained_devices = []
                for item in devices:
                    if item.get("status") != "pending":
                        retained_devices.append(item)
                        continue
                    try:
                        requested_at = datetime.fromisoformat(item.get("requestedAt", ""))
                        if requested_at.tzinfo is None:
                            requested_at = requested_at.replace(tzinfo=timezone.utc)
                        if requested_at.timestamp() >= cutoff:
                            retained_devices.append(item)
                    except (TypeError, ValueError):
                        continue
                devices[:] = retained_devices
                device = next(
                    (item for item in devices if item.get("deviceId") == device_id),
                    None,
                )
                if device is None:
                    active_devices = sum(
                        item.get("status") in ("pending", "approved")
                        for item in devices
                    )
                    if active_devices >= MAX_PAIRED_DEVICES:
                        return jsonify(error="The device list is full; remove an old device first."), 429
                    device = {
                        "deviceId": device_id,
                        "name": name.strip(),
                        "status": "pending",
                        "requestedAt": datetime.now(timezone.utc).isoformat(),
                        "token": "",
                    }
                    devices.append(device)
                    save_state(state)
            return jsonify({"ok": True, "status": device["status"]})
        except (ValueError, TypeError, AttributeError) as error:
            return jsonify(error=str(error) or "Invalid pairing request."), 400
        except OSError:
            return jsonify(error="Could not save pairing request."), 500

    @app.route("/extension/pair/status", methods=["GET", "OPTIONS"])
    def pair_status():
        if request.method == "OPTIONS":
            if not _is_extension_origin(request.headers.get("Origin", "")):
                return jsonify(error="Extension origin required."), 403
            return "", 204
        origin = request.headers.get("Origin", "")
        if origin and not _is_extension_origin(origin):
            return jsonify(error="Extension origin required."), 403
        try:
            device_id = str(uuid.UUID(request.args.get("deviceId", "")))
        except (ValueError, AttributeError):
            return jsonify(error="Invalid device ID."), 400
        try:
            with STATE_LOCK:
                device = next(
                    (item for item in load_state()["devices"] if item.get("deviceId") == device_id),
                    None,
                )
                if device is None:
                    return jsonify(error="Pairing request not found."), 404
                result = {"status": device["status"]}
                if device["status"] == "approved":
                    result["token"] = device["token"]
                return jsonify(result)
        except (OSError, ValueError):
            return jsonify(error="Could not read pairing status."), 500

    @app.route("/extension/devices/<device_id>/<action>", methods=["POST"])
    def manage_device(device_id, action):
        auth_error = require_viewer_auth()
        if auth_error:
            return auth_error
        origin_error = require_viewer_write_origin()
        if origin_error:
            return origin_error
        if action not in ("approve", "revoke", "remove"):
            return jsonify(error="Unknown device action."), 404
        try:
            device_id = str(uuid.UUID(device_id))
        except (ValueError, AttributeError):
            return jsonify(error="Invalid device ID."), 400
        try:
            with STATE_LOCK:
                state = load_state()
                device = next(
                    (item for item in state["devices"] if item.get("deviceId") == device_id),
                    None,
                )
                if device is None:
                    return jsonify(error="Device not found."), 404
                if action == "approve":
                    device["status"] = "approved"
                    device["token"] = secrets.token_urlsafe(48)
                    device["commands"] = []
                    device["approvedAt"] = datetime.now(timezone.utc).isoformat()
                    device.pop("error", None)
                elif action == "revoke":
                    device["status"] = "revoked"
                    device["token"] = ""
                    device["commands"] = []
                    device["revokedAt"] = datetime.now(timezone.utc).isoformat()
                else:
                    state["devices"].remove(device)
                save_state(state)
        except (OSError, ValueError):
            return jsonify(error="Could not update device access."), 500
        return jsonify({"ok": True, "status": device.get("status", "removed")})

    @app.get("/latest-screenshot")
    def get_screenshot():
        auth_error = require_viewer_auth()
        if auth_error:
            return auth_error
        path = screenshot_path()
        if not path.is_file():
            return jsonify(error="No screenshot has been received."), 404
        return send_file(path, mimetype="image/jpeg", conditional=False)

    @app.route("/report", methods=["POST", "OPTIONS"])
    def report():
        if request.method == "OPTIONS":
            if not _is_extension_origin(request.headers.get("Origin", "")):
                return jsonify(error="Extension origin required."), 403
            return "", 204
        auth_error = require_api_auth()
        if auth_error:
            return auth_error
        payload = request.get_json(silent=True)
        try:
            tabs = _validate_tabs(payload)
            active_tab_reported = "activeTab" in payload
            active_tab = (
                _validate_active_tab(payload.get("activeTab"), tabs)
                if active_tab_reported
                else None
            )
        except ValueError as error:
            return jsonify(error=str(error)), 400
        try:
            with STATE_LOCK:
                state = load_state()
                state["tabs"] = tabs
                now = datetime.now(timezone.utc)
                state["lastUpdated"] = now.isoformat()
                device = authenticated_device(state)
                if device:
                    device["lastSeen"] = state["lastUpdated"]
                    device["tabs"] = tabs
                    if active_tab_reported:
                        _record_active_visit(device, active_tab, now)
                save_state(state)
        except (OSError, ValueError):
            return jsonify(error="Could not save tab report."), 500
        return jsonify(ok=True, count=len(tabs))

    @app.route("/capture", methods=["POST", "OPTIONS"])
    def capture():
        if request.method == "OPTIONS":
            if not _is_extension_origin(request.headers.get("Origin", "")):
                return jsonify(error="Extension origin required."), 403
            return "", 204
        auth_error = require_api_auth()
        if auth_error:
            return auth_error
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify(error="Expected a JSON object."), 400
        image = payload.get("image")
        prefix = "data:image/jpeg;base64,"
        if not isinstance(image, str) or not image.startswith(prefix):
            return jsonify(error="Expected a JPEG screenshot."), 400
        try:
            image_bytes = base64.b64decode(image[len(prefix):], validate=True)
        except (ValueError, binascii.Error):
            return jsonify(error="Invalid base64 screenshot."), 400
        if (
            len(image_bytes) > MAX_SCREENSHOT_BYTES
            or not image_bytes.startswith(b"\xff\xd8")
            or not image_bytes.endswith(b"\xff\xd9")
        ):
            return jsonify(error="Invalid or oversized JPEG screenshot."), 400

        title = payload.get("title", "")
        url = payload.get("url", "")
        screenshot_tab = None
        if isinstance(title, str) and isinstance(url, str):
            parsed = urlsplit(url)
            if parsed.scheme in ("http", "https") and parsed.netloc:
                screenshot_tab = {
                    "title": title[:MAX_TITLE_LENGTH],
                    "url": url[:MAX_URL_LENGTH],
                }
        try:
            with STATE_LOCK:
                ensure_data_directory()
                temporary = screenshot_path().with_suffix(".tmp")
                descriptor = os.open(
                    temporary,
                    os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                    0o600,
                )
                with os.fdopen(descriptor, "wb") as screenshot_file:
                    screenshot_file.write(image_bytes)
                os.replace(temporary, screenshot_path())
                os.chmod(screenshot_path(), 0o600)
                state = load_state()
                state["screenshotUpdated"] = datetime.now(timezone.utc).isoformat()
                state["screenshotTab"] = screenshot_tab
                device = authenticated_device(state)
                if device:
                    device["lastSeen"] = state["screenshotUpdated"]
                    if screenshot_tab:
                        screenshot_tab["deviceId"] = device.get("deviceId", "")
                        screenshot_tab["deviceName"] = device.get(
                            "name",
                            "Personal Dashboard extension",
                        )
                save_state(state)
        except OSError:
            return jsonify(error="Could not save screenshot."), 500
        return jsonify(ok=True)

    return app


app = create_app()
