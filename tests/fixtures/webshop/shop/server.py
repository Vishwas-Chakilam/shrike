import os
from http.server import ThreadingHTTPServer
from pathlib import Path

from shop import database
from shop.api import api
from shop.pages import pages
from shop.router import Response, Router, handler_for

STATIC = Path(__file__).resolve().parent.parent / "static"
site = Router()
site.routes = [*pages.routes, *api.routes]


@site.route("/static/style.css")
def style(request):
    return Response((STATIC / "style.css").read_bytes(), content_type="text/css")


def main():
    database.create()
    server = ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8000"))), handler_for(site))
    print(f"Listening on port {server.server_port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
