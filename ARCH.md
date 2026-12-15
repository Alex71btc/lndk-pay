## Architecture
There are three components relevant to our architecture:

1. [LDK](https://github.com/lightningdevkit/rust-lightning): imported as a dependency to provide onion message processing and forwarding capabilities.
2. [LND](https://github.com/lightningnetwork/lnd): the grpc API that is exposed by the target LND node built with the appropriate rpc subservers.
3. [LNDK](https://github.com/lndk-org/lndk): a thin rust shim that connects to LND's API (via grpc), acting as a shim that connects LND's APIs to LDK's functionality and providing input/output to the LND node.

The use of LND's flexible API and LDK's modular lightning library allows us to re-use the bolt 12 implementation in LDK. LNDK itself is intended to act as a simple shim that facilitates communication between LND and the LDK library - wrapping API calls in trait implementations for LDK, converting types and passing messages between the LDK state machine and LND's APIs.

So, basically, Frankeinstein's monster. With extra steps.

### Shared BOLT12 Pay releases and relay networking

Umbrel, StartOS and standalone Docker use one BOLT12 Pay upstream release
and a common AMD64/ARM64 base image. Application code, Khatru integration,
UI, configuration schema, storage and security behavior are shared.
Platform packages supply the operating-system integration, ports and service
interfaces. They use the common release without functional patches.

The relay separates its runtime listener, the local address advertised to new
NWC clients and prospective public WSS metadata. The platform-neutral address
model remains the same across Docker networking, Umbrel's separate relay port
and a StartOS SDK5 WebSocket service interface. Cloudflare Tunnel, Tailscale,
native StartOS access and generic reverse proxies are deployment choices
outside the application. The application's authentication and relay access
policy apply independently of the transport provider.

The runtime listener stays on IPv4 loopback and uses an application-only
credential. A separate client listener applies the same pair-scoped policy
in Docker, Umbrel and StartOS. Both listeners default to loopback. A private
network test may explicitly bind the client listener on another interface
or use a WSS terminator. Public operation requires the remaining WP1c review
and acceptance of client, proxy and credential-handling behavior.
[WP4.1 implementation and acceptance](docs/wp4.1-relay-access.md)
[WP4.2 private Docker and wallet acceptance](docs/wp4.2-real-wallet-testing.md)

The client listener can expose an operator-enabled, read-only
`/zap-receipts` path. It uses a bounded volatile projection of receipts
verified and retained by the existing Zap worker. It never uses the NWC
event buffer or pair routes. Encrypted Zap notifications continue through
the existing external Identity relays.
[WP4.3 receipt architecture and acceptance](docs/wp4.3-zap-receipts.md)

### Onion Messages
Onion messaging is implemented using a custom version of LDK's [OnionMessenger](https://github.com/lightningdevkit/rust-lightning/blob/435b3b480283e40f7b8a945eff6465438f39cd5b/lightning/src/onion_message/messenger.rs#L106) that can use LND's node key to process onion messages. This is achieved by implementing the [NodeSigner](https://github.com/lightningdevkit/rust-lightning/blob/fac5373687a4c7919c8639744dc712d922082cc3/lightning/src/chain/keysinterface.rs#L452) trait, making relevant calls to LND's `signerrpc` API to perform ECDH ops with the node's private key. All other components can use the built-in options available in LDK.

![Onion messenger](docs/arch-onionmessenger.png)

Once we have an `OnionMessenger` that can process messages on behalf of the LND node, we need to handle events that are relevant to the messenger.
1. [SubscribePeerEvents](https://lightning.engineering/api-docs/api/lnd/lightning/subscribe-peer-events#grpc): subscribe to peer events and notify the `OnionMessenger` of `peer_connected` and `peer_disconnected` events.
2. [SubscribeCustomMessages](https://lightning.engineering/api-docs/api/lnd/lightning/subscribe-custom-messages#grpc): receive incoming onion messages from LND and deliver them to the `OnionMessenger` via `handle_onion_message`
3. [SendCustomMessage](https://lightning.engineering/api-docs/api/lnd/lightning/send-custom-message#grpc): poll the `OnionMessenger` for `next_onion_message_for_peer` and deliver queued outbound onion messages to LND for sending.

![Onion message processing](docs/arch-onionmessageflow.png)
