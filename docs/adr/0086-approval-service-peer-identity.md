# ADR 0086 — Authenticate the approval service with a lightweight XPC requirement

Gate Clients authenticate the approval service before accepting its replies.
On macOS 14.4 and later, XPC can enforce all three signing facts together on
the connection: Developer ID validation category (6), team `ZU76A67LGU`, and
signing identifier `com.automicvault`. Install that requirement once before
activating the connection. A configuration or verification failure ends the
request. The listener independently verifies incoming Gate Clients.

The former certificate requirement could trigger a `com.apple.trustd.agent`
lookup in the client's sandbox. A signed CLI using the lightweight requirement
completed a read-only request with that lookup denied. Blocking lookup of the
approval service itself still prevented the request. macOS 14.4 is the minimum
for this API. The Developer ID category restricts the peer to the distribution
channel used for the shipped app.

[Issue 448](https://github.com/automic-vault/automic-vault/issues/448)
