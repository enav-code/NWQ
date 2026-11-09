import os
import sys

PROJECT_DIR = "/home/stratview/NWQ"
if PROJECT_DIR not in sys.path:
    sys.path.insert(0, PROJECT_DIR)

# Configure fresh DASHBOARD_VIEWER_USER and DASHBOARD_VIEWER_PASSWORD values
# only in the private PythonAnywhere WSGI file or the web app's environment.

from app import app as application
