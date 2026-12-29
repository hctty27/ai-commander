"""Strict process-local HTTPS fetch for the disposable Windows v2 proof.

Not a production downloader. No proxy, redirects, native trust changes,
certificate callback, or verification bypass. Uses Python standard library
TLS with the exact supplied synthetic CA and normal hostname verification.
"""
import argparse
import http.client
import pathlib
import ssl
import sys
import time
from urllib.parse import urlsplit

ROUTES = {"/tls-probe", "/packages/first.zip", "/packages/next.zip"}
PACKAGE_LIMIT = 40 * 1024 * 1024

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("origin")
    parser.add_argument("url")
    parser.add_argument("ca", type=pathlib.Path)
    parser.add_argument("output", type=pathlib.Path)
    args = parser.parse_args()
    origin, requested = urlsplit(args.origin), urlsplit(args.url)
    if (
        origin.scheme != "https"
        or origin.hostname != "127.0.0.1"
        or not origin.port or not (1 <= origin.port <= 65535)
        or origin.username is not None or origin.password is not None
        or origin.path not in ("", "/") or origin.query or origin.fragment
        or origin.netloc != f"127.0.0.1:{origin.port}"
        or requested.scheme != origin.scheme or requested.netloc != origin.netloc
        or requested.path not in ROUTES or requested.query or requested.fragment
        or args.url != f"https://127.0.0.1:{origin.port}{requested.path}"
    ):
        print("FIXTURE ENDPOINT REFUSED", file=sys.stderr)
        return 2
    if args.output.exists() or not args.ca.is_file():
        print("FIXTURE PATH REFUSED", file=sys.stderr)
        return 2

    # CAFILE supplies the explicit per-process test trust anchor. Neither OS
    # certificate store nor any ambient proxy/configuration is consulted.
    # HTTPConnection does not follow redirects, and target host is fixed.
    tls = ssl.create_default_context(cafile=str(args.ca))
    if not tls.check_hostname or tls.verify_mode != ssl.CERT_REQUIRED:
        raise RuntimeError("fixture TLS requires normal verification")
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    deadline = time.monotonic() + 30
    conn = http.client.HTTPSConnection(
        "127.0.0.1", origin.port, timeout=5, context=tls
    )
    created = False
    completed = False
    try:
        conn.request("GET", requested.path, headers={"Connection": "close"})
        response = conn.getresponse()
        if response.status != 200:
            print(f"FIXTURE HTTP STATUS {response.status}", file=sys.stderr)
            return 22
        limit = 4096 if requested.path == "/tls-probe" else PACKAGE_LIMIT
        lengths = response.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not lengths[0].isdigit():
            raise ValueError("invalid content length")
        expected = int(lengths[0])
        if not 0 < expected <= limit or response.getheader("Transfer-Encoding"):
            raise ValueError("invalid bounded content length")
        count = 0
        with args.output.open("xb") as output:
            created = True
            while True:
                if time.monotonic() > deadline:
                    raise TimeoutError("overall fixture transfer deadline")
                chunk = response.read(65536)
                if not chunk:
                    break
                count += len(chunk)
                if count > expected:
                    raise ValueError("fixture response exceeded length")
                output.write(chunk)
            if count != expected:
                raise ValueError("fixture response shorter than declared length")
        completed = True
        print("200")
        return 0
    except ssl.SSLCertVerificationError as exc:
        # Fixture-specific code 60 denotes actual Python TLS verification
        # rejection, not an HTTP status or a blanket transport error.
        print(f"CERTIFICATE_VERIFY_FAILED verify_code={exc.verify_code}", file=sys.stderr)
        return 60
    except (OSError, ValueError, http.client.HTTPException) as exc:
        print(f"FIXTURE HTTPS ERROR {type(exc).__name__}", file=sys.stderr)
        return 3
    finally:
        conn.close()
        if created and not completed:
            args.output.unlink(missing_ok=True)

if __name__ == "__main__":
    sys.exit(main())
