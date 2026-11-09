# PythonAnywhere remote viewer

This folder hosts the remote viewer at `https://stratview.pythonanywhere.com/`.
Its Screens, Activity, Screenshots, Website rules, and Saved scenes views match
the local viewer and are now presented together on one scrollable page. The
section controls jump within that page. Website rules and scenes are stored on
the server and applied by the connected extension on its next policy check.

The Screens cards show the latest screenshot only for the matching tab. Other
open tabs are not captured. If the matching website is blocked, the card hides
the screenshot and offers an Unblock action instead. Blocked tabs remain in the
open-tabs list under their original website URL rather than disappearing when
the extension redirects them to its blocked page.

The viewer refreshes live data once per second while its tab is visible.
Tab changes are reported by the extension shortly after they occur, and the
latest visible-tab screenshot is refreshed about every two seconds.
While a normal web tab or the extension's blocked page is visible, the extension
checks remote blocking rules about every 1.5 seconds; when the browser is idle,
Chrome's service-worker alarm provides a slower fallback check.

Tab titles, URLs, and screenshots can be sensitive. Reports are sent only after
the browser is approved in the viewer. Use remote reporting only with the
computer user's knowledge and consent.

## Deploy the website

1. Upload `app.py` and `index.html` to `/home/stratview/`, the directory used
   by the currently configured PythonAnywhere web app.
2. Create a PythonAnywhere Flask web app for the `stratview` account and install
   `requirements.txt` in the app's virtualenv:

   ```text
   pip install -r /home/stratview/NWQ/pythonanywhere/requirements.txt
   ```

3. Configure the web app's WSGI file to import `app.py` from
   `/home/stratview`. In the private WSGI configuration (not this source
   file), set fresh `DASHBOARD_VIEWER_USER` and `DASHBOARD_VIEWER_PASSWORD`
   values before reloading. The WSGI file no longer needs a shared extension
   API key.
4. Reload the web app and confirm
   `https://stratview.pythonanywhere.com/` prompts for the viewer username and
   password.

## Install and connect the extension

The source extension and Windows installer automatically request pairing; no
API key is entered or embedded. Open the hosted viewer, sign in, select
the **Website rules** section, and approve each pending browser. Each approved
installation receives its own random bearer token. Use **Revoke** to invalidate
a browser's token or **Remove** to clear a revoked device from the list.

Tab reports, screenshots, and remote policy requests use HTTPS and the
per-device token. Pending pairing requests expire after seven days. The viewer
uses separate HTTP Basic credentials. Local website-blocking controls remain
available; hosted Website rules and Saved scenes apply to approved extensions.

## Data and access

- Pairing requires an explicit approval in the authenticated viewer; pending
  requests cannot send reports or receive rules.
- Per-device tokens are stored in the viewer's `instance/state.json` with
  owner-only file permissions. Keep the instance directory private.
- Remote rule changes normally take effect within about 1.5 seconds while a
  web tab or the blocked-page screen is visible; Chrome's service-worker alarm
  is the slower idle fallback. Application status is shown in Website rules.
- The hosted viewer requires its own username and password.
- If viewer credentials or any older shared API key were exposed, rotate them.
- Remove `instance/state.json` and `instance/latest.jpg` from the app folder to
  erase the latest stored report and screenshot.
