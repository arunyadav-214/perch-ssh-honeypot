"""Launch both Perch listeners on IPv4 loopback."""
import argparse
import asyncio
import errno
import sqlite3
import webbrowser
from pathlib import Path

from .sensor import HOST, Sensor
from .store import History
from .web import Dashboard


async def listen(handler, port, default, limit):
    """Use an OS-assigned local port if a preferred default is already occupied."""
    try:
        return await asyncio.start_server(handler, HOST, default if port is None else port, limit=limit)
    except OSError as exc:
        if port is not None or exc.errno not in (errno.EADDRINUSE, errno.EACCES, 10048, 10013):
            raise
        print(f"Default port {default} unavailable. Selecting an available local port.")
        return await asyncio.start_server(handler, HOST, 0, limit=limit)


async def serve(args, history):
    sensor = Sensor(history)
    async with await listen(sensor.handle, args.port, 2222, 35000) as ssh:
        dashboard = Dashboard(sensor, ssh.sockets[0].getsockname()[1])
        http = await listen(dashboard.handle, args.web_port, 8787, 8192)
        async with http:
            url = f"http://{HOST}:{http.sockets[0].getsockname()[1]}/"
            print(f"Perch SSH honeypot   {HOST}:{dashboard.port}")
            print(f"Dashboard            {url}")
            print("Local lab only. Press Ctrl+C to stop both listeners.", flush=True)
            if args.open:
                webbrowser.open(url)
            await asyncio.Event().wait()


def main():
    parser = argparse.ArgumentParser(description="Run Perch on this computer only")
    parser.add_argument("--port", type=int, help="Local SSH decoy port (prefers 2222)")
    parser.add_argument("--web-port", type=int, help="Local dashboard port (prefers 8787)")
    parser.add_argument("--open", action="store_true", help="Open the dashboard automatically")
    args = parser.parse_args()
    ports = (2222 if args.port is None else args.port, 8787 if args.web_port is None else args.web_port)
    if not all(1024 <= p <= 65535 for p in ports) or ports[0] == ports[1]:
        parser.error("Choose two different port numbers between 1024 and 65535")
    try:
        folder = Path(__file__).resolve().parent.parent / "data"
        folder.mkdir(exist_ok=True)
        history = History(folder / "perch.sqlite3")
        try:
            asyncio.run(serve(args, history))
        finally:
            history.close()
    except KeyboardInterrupt:
        print("\nPerch stopped.")
    except (sqlite3.Error, OSError) as error:
        parser.exit(1, f"Could not run Perch: {error}\nCheck port availability and folder permissions.\n")


if __name__ == "__main__":
    main()
