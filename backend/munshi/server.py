"""Start Munshi: the API and the dashboard on one address.

    python -m munshi.server                 # MONGODB_URI from the environment, or the database saved in Settings
    python -m munshi.server --memory        # try it without a database: everything is lost when it stops
    python -m munshi.server --demo          # sample data and a demo login, in memory
    python -m munshi.server reset-password someone@example.com
"""
from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path

DEMO_EMAIL, DEMO_PASSWORD = "demo@munshi.dev", "Munshi-demo-2026!"
DIST = Path(os.environ.get("MUNSHI_DASHBOARD_DIR") or Path(__file__).resolve().parents[2] / "frontend" / "dist")


def add_dashboard(app, dist: Path) -> None:
    """Serve the built dashboard; unknown paths get index.html, because pages are routed in the browser."""
    from fastapi import HTTPException
    from fastapi.responses import FileResponse

    root = dist.resolve()

    @app.get("/{path:path}", include_in_schema=False)
    def dashboard(path: str):
        if path == "api" or path.startswith("api/"):
            raise HTTPException(404, "Not found")
        file = (root / path).resolve()
        if path and file.is_file() and root in file.parents:
            cache = "public, max-age=31536000, immutable" if path.startswith("assets/") else "no-cache"
            return FileResponse(file, headers={"Cache-Control": cache})
        return FileResponse(root / "index.html", headers={"Cache-Control": "no-cache"})


def _database(args) -> None:
    """Choose the database: the environment wins, then the choice saved on the Settings page."""
    from . import db_settings, vault

    start_env, file = dict(os.environ), vault.data_dir() / "munshi.env"
    if args.demo or args.memory:
        os.environ["MUNSHI_DB_BACKEND"] = "mongomock"
        os.environ["MUNSHI_DEMO"] = "true" if args.demo else "false"
    if args.demo:
        return
    if start_env.get("MONGODB_URI") and not args.memory:
        return
    saved = db_settings.read_file(file)
    if not args.memory and saved.get("MUNSHI_STORAGE") == db_settings.MONGODB:
        for key in ("MONGODB_URI", "MUNSHI_DB_NAME"):
            os.environ[key] = saved[key]
    elif not args.memory:
        raise SystemExit("Munshi needs a MongoDB database. Set MONGODB_URI, or start with --memory to choose one on the Settings "
                         "page. To look around with sample data, use --demo.")

    def restart() -> None:
        flags = [a for a in sys.argv[1:] if a != "--memory"]
        if db_settings.read_file(file).get("MUNSHI_STORAGE") != db_settings.MONGODB:
            flags.append("--memory")
        print("Restarting to apply the database settings", flush=True)
        os.execve(sys.executable, [sys.executable, "-m", "munshi.server", *flags], start_env)

    db_settings.configure(file, restart)


def _connect() -> None:
    from . import db as dbmod
    from .config import get_settings

    if get_settings().db_backend == "mongomock":
        return
    try:
        dbmod.get_client().admin.command("ping")
    except Exception as exc:
        raise SystemExit(f"Cannot reach the database ({type(exc).__name__}). Check MONGODB_URI and that MongoDB is running; in Atlas, "
                         "check Network Access.")


def _demo() -> None:
    from scripts.seed_demo import seed

    from . import db as dbmod
    from . import users

    users.create(DEMO_EMAIL, DEMO_PASSWORD, "owner")
    seed(dbmod.get_db())  # clears what it replaces, so the name comes after it
    users.rename_organization("Acme Corp (demo)")
    print(f"Demo login: {DEMO_EMAIL} / {DEMO_PASSWORD}", flush=True)


def reset_password(email: str) -> None:
    from . import users

    user = users.find(email)
    if not user:
        raise SystemExit(f"{email} has no login")
    print(f"Temporary password for {user['email']}: {users.reset_password(user['_id'], 'owner')}")


def main() -> None:
    parser = argparse.ArgumentParser(prog="munshi", description="Munshi: AWS inventory, costs and risks for your organisation")
    parser.add_argument("command", nargs="?", choices=["run", "reset-password"], default="run")
    parser.add_argument("email", nargs="?")
    parser.add_argument("--host", default="127.0.0.1", help="address to listen on (default: this computer only)")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--memory", action="store_true", help="no database: everything is lost when Munshi stops")
    parser.add_argument("--demo", action="store_true", help="sample data in memory, with a demo login")
    args = parser.parse_args()
    if args.command == "reset-password" and (not args.email or args.demo or args.memory):
        parser.error("use: reset-password someone@example.com")
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    for noisy in ("botocore", "pymongo", "urllib3", "httpx"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    _database(args)
    _connect()
    if args.command == "reset-password":
        return reset_password(args.email)

    import uvicorn

    from . import scheduler, users
    from .api.app import app

    if args.demo:
        _demo()
    elif args.memory:
        print("No database: everything is lost when Munshi stops. Choose a database in Settings.", flush=True)
    if (DIST / "index.html").is_file():
        add_dashboard(app, DIST)
    else:
        print(f"The dashboard is not built ({DIST}). Only the API is available.", flush=True)
    if users.setup_required():
        print(f"\n  First start: open Munshi in the browser and create the owner's login.\n  Setup code: {users.setup_code()}\n", flush=True)
    scheduler.start()
    uvicorn.run(app, host=args.host, port=args.port, server_header=False, proxy_headers=False)


if __name__ == "__main__":
    main()
