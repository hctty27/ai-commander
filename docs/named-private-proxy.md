# Named HTTPS private proxy listener

The ordinary preview/TLS listener and named fixture still bind literal
loopback. The named production candidate can explicitly opt into a private
IPv4 origin listener behind an operator-managed reverse proxy or tunnel:

- `AIC_NAMED_HTTPS_MODE=production-candidate`
- `AIC_NAMED_PRIVATE_PROXY=1`
- Do **not** set `AIC_NAMED_LOOPBACK_PROXY` at the same time.
- Pass a fixed, nonzero-port RFC1918 IPv4 address assigned to this server's
  private network interface. This is never a wildcard, loopback, public
  address, IPv6 address, or a caller-selected MCP argument.
- Keep the existing canonical public HTTPS OIDC issuer/resource URLs,
  Google OIDC credentials, exact verified owner and introspection
  credentials, and separate private persistent databases.
- Keep both the existing TLS certificate and private key configured.
  TLS/WSS is mandatory on the private origin too; there is no plaintext
  fallback or certificate-verification bypass.

For a shared Docker network, assign a fixed unused private address and a
unique network DNS alias. Do not publish the server port on the host. Route
the reverse proxy to `https://<network-alias>:<private-port>`, with the
configured public DNS certificate name used for SNI/certificate verification
and the existing public Host authority supplied. Keep certificate validation
enabled. An untrusted network peer must not be treated as owner merely because
it connects on the private network; all existing OAuth, Host, TLS, CIMD
and owner checks still apply.

An RFC1918 listener is not a firewall: its private network must remain
operator-controlled. The opt-in does not itself create/change Docker
networks, DNS, tunnel routes, published ports or proxy ACLs. Public ingress,
if enabled by the operator, still goes through the existing named HTTPS
authorization scheme.

The persistent database identity binding does not include listener/proxy
selection and is unchanged: mode, exact origin, provider, verified owner and
OIDC client remain the binding. This change does not migrate or reset
credentials, devices, grants or databases. Preserve those values and paths
when changing only the listener. Legacy loopback-proxy mode remains supported
with exactly its previous listener boundary.

The existing named fixture and test-bearer preview cannot select this private
listener. Unit tests check exact RFC1918 range boundaries, forbidden families
and port zero. Synthetic startup checks in `tests/oidc_login.py` reject
invalid combinations, disabled/invalid TLS and test/fixture credentials;
the valid private-address/canonical HTTPS port-mismatch combination advances
only to the existing exact issuer/resource and owner/credential validation.
These guards are tested without contacting a live OIDC provider or binding a
non-loopback address. Real production deployment requires separate verification
of the private interface, proxy TLS, origin Host, OAuth and WSS.
