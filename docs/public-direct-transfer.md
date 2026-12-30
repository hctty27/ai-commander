# Public direct device-to-device file transfer

Private LAN direct remains preferred. If the private attempt cannot establish
or complete, the coordinator may try separately negotiated public direct only
after both prior workers are detached and the authoritative destination offset
is known. Otherwise relay through the existing authenticated Cloud transport.
No automatic retry after an uncertain destination commit.

## Public direct eligibility

- Both current authenticated paired devices must negotiate the additive
  `x-aic-file-transfer-public-direct: file_transfer_public_direct_v1`
  capability. Old Cloud/Agent peers retain existing private and relay modes.
- Cloud must have independent provenance for each actual current transport
  peer address (for example a directly accepted TCP socket), exact same-family
  global unicast addresses, and the exact account/client/grant/device session
  and active transfer. Client-supplied IP addresses and untrusted forwarded
  headers cannot establish that provenance.
- Source Agent verifies its actual WSS local socket address equals the
  attested global source IP, binds only that specific interface and one
  ephemeral high port, and offers a one-use TLS certificate. Destination
  attempts only that exact offered, attested IP/port and pins exact certificate
  bytes before sending the single-transfer random secret and exact
  source/destination/transfer identities. No DNS or other target is tried.
- Destination can use its actual WSS local private/CGNAT/ULA outbound address
  of the same family if Cloud independently observed its public egress and
  source receives the TCP connection from that exact observed address. This
  does not open an inbound listener on the destination. Egress mismatch fails
  closed. Destination with globally assigned WSS local address must match its
  attested public address.
- Special-use, metadata/control, loopback, multicast, link-local and private
  third-party destination addresses are excluded. Listening and connection
  attempts have short bounds; an unrelated peer is refused before TLS. The
  ephemeral public certificate has a bounded validity window and its private
  key/listener/credential are not reused. Cancellation/disconnect stops the
  owned worker before relay can write further bytes.
- Direct TLS only stages data. Exact existing source identity, destination
  no-clobber, size and SHA-256 verification, finish and cleanup remain in the
  native transfer kernel, not in the network transport.

## What this does not do

No automatic firewall changes, UPnP, port mapping, generic probing, public
service exposure, inbound NAT changes or hole punching. If source does not
own a directly reachable attested address, egress differs, a firewall blocks
the port, device address changes, or Cloud cannot prove actual peer provenance
behind a reverse proxy/tunnel, safely fall back to relay. This is not universal
NAT/CGNAT traversal and no claim is made that all internet-connected devices
can use public direct. An authenticated peer address verifies the route target
scope, not that a source-selected random port will be reachable; exact
ephemeral TLS pin prevents sending credentials or data to an unrelated service.

The native isolated network fixture uses two disposable GitHub runner Linux
namespaces joined only by veth with peer-only /32 routes. Global-shaped test
addresses are not attached to a host or Internet route. It exercises real
native source/destination kernels, actual TLS transfer and resume, wrong
certificate/secret/device identity/peer, cancellation, timeout, no-clobber and
verified relay fallback. It does not modify a user's machine, firewall or
paired production device.

