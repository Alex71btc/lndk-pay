# WP6.4 – Proxy and cookie security

## Manual acceptance

- Cloudflare HTTPS login successful.
- Automatic Secure attributes verified for pay_session,
  csrf_token and nwc_session.
- No forced Secure environment variable required.
- Logout removes browser cookies.
- Re-login successful.
- Local HTTP login via 127.0.0.1 remains functional.

## Outstanding release requirements

- Verify native LAN HTTPS on StartOS and Umbrel 2.x.
- Verify platform proxy trust boundaries.
- Verify HTTP compatibility on older platforms.
- Verify Secure cookies on all supported HTTPS access paths.
- Verify local NWC unlock compatibility.
