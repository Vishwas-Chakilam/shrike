"""Exit with 0 if the server in this container answers."""

import http.client


def main():
    connection = http.client.HTTPConnection("127.0.0.1", 8000, timeout=2)
    connection.request("GET", "/health")
    return 0 if connection.getresponse().status == 200 else 1


if __name__ == "__main__":
    raise SystemExit(main())
