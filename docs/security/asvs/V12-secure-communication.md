# V12 Secure Communication

Target level: **L2**. Status values and evidence rules: [README](README.md).

## V12.1 General TLS Security Guidance

| ID | L | Requirement | Status | Evidence |
|---|---|---|---|---|
| V12.1.1 | 1 | Verify that only the latest recommended versions of the TLS protocol are enabled, such as TLS 1.2 and TLS 1.3. The latest version of the TLS protocol must be the preferred option. | Met | `deploy/nginx/keystead-vm.conf` (ssl_protocols TLSv1.2 TLSv1.3); `deploy/apache/keystead.conf` (SSLProtocol -all +TLSv1.2 +TLSv1.3); TLS 1.3 is chosen whenever the client supports it; Docker: TLS terminated by the operator's proxy (`docs/ops/docker.md`, Reverse proxy and HTTPS) |
| V12.1.2 | 2 | Verify that only recommended cipher suites are enabled, with the strongest cipher suites set as preferred. L3 applications must only support cipher suites which provide forward secrecy. | Met | `deploy/nginx/keystead-vm.conf` and `deploy/apache/keystead.conf`: TLS 1.2 and 1.3 only, Mozilla intermediate cipher list without DHE (ECDHE with AES-GCM or ChaCha20-Poly1305), no session tickets; in Docker the operator's TLS proxy decides (`docs/ops/docker.md`) |
| V12.1.3 | 2 | Verify that the application validates that mTLS client certificates are trusted before using the certificate identity for authentication or authorization. | N/A | No mTLS client certificate authentication is used; sign-in is local, LDAP or Entra ID (`config/packages/security.yaml`) |
| V12.1.4 | 3 | Verify that proper certification revocation, such as Online Certificate Status Protocol (OCSP) Stapling, is enabled and configured. | Out of scope | |
| V12.1.5 | 3 | Verify that Encrypted Client Hello (ECH) is enabled in the application's TLS settings to prevent exposure of sensitive metadata, such as the Server Name Indication (SNI), during TLS handshake processes. | Out of scope | |

## V12.2 HTTPS Communication with External Facing Services

| ID | L | Requirement | Status | Evidence |
|---|---|---|---|---|
| V12.2.1 | 1 | Verify that TLS is used for all connectivity between a client and external facing, HTTP-based services, and does not fall back to insecure or unencrypted communications. | Met | Port 80 redirects to HTTPS (`deploy/nginx/keystead-vm.conf`, `deploy/apache/keystead.conf`); HSTS max-age=63072000; includeSubDomains on secure requests (`src/Shared/Http/SecurityHeadersSubscriber.php`; `tests/Functional/Shared/SecurityHeadersTest.php::testHstsOnlyOverHttps`); session cookie Secure over HTTPS (`config/packages/framework.yaml` cookie_secure auto); Docker app bound to 127.0.0.1 behind a TLS proxy, forwarded headers only from TRUSTED_PROXIES (`deploy/docker/compose.yaml`, `docs/ops/docker.md`; `tests/Functional/Shared/TrustedProxyTest.php`) |
| V12.2.2 | 1 | Verify that external facing services use publicly trusted TLS certificates. | Met | `docs/ops/network.md` (publicly trusted certificates for instances reachable from outside; an internal CA only for internal instances) |

## V12.3 General Service to Service Communication Security

| ID | L | Requirement | Status | Evidence |
|---|---|---|---|---|
| V12.3.1 | 2 | Verify that an encrypted protocol such as TLS is used for all inbound and outbound connections to and from the application, including monitoring systems, management tools, remote access and SSH, middleware, databases, mainframes, partner systems, or external APIs. The server must not fall back to insecure or unencrypted protocols. | Partial | `docs/ops/network.md`: PostgreSQL with sslmode=verify-full is supported; TLS to MySQL/MariaDB cannot be configured through DATABASE_URL (use a local database or a tunnel); the bundled Docker MariaDB is reached on the internal network only |
| V12.3.2 | 2 | Verify that TLS clients validate certificates received before communicating with a TLS server. | Met | LDAP: LDAP_OPT_X_TLS_REQUIRE_CERT=HARD per connection and library-wide (`src/Directory/Ldap/LdapClient.php`; `tests/Integration/Directory/LdapClientTest.php::testEachConnectionIsVerifiedAgainstItsOwnCa`); HTTP: Symfony HttpClient with default peer and host verification, no override (`config/services.yaml` keystead.entra_http_client); database: `docs/ops/database.md` recommends sslmode=verify-full for PostgreSQL |
| V12.3.3 | 2 | Verify that TLS or another appropriate transport encryption mechanism used for all connectivity between internal, HTTP-based services within the application, and does not fall back to insecure or unencrypted communications. | Met | Internal HTTP hops stay on the host: nginx to PHP-FPM over a unix socket on VMs (`deploy/nginx/keystead-vm.conf`, `deploy/php-fpm/keystead.conf`) and over loopback inside the container (`deploy/docker/nginx.conf`); the container port is published on 127.0.0.1 only (`deploy/docker/compose.yaml`) |
| V12.3.4 | 2 | Verify that TLS connections between internal services use trusted certificates. Where internally generated or self-signed certificates are used, the consuming service must be configured to only trust specific internal CAs and specific self-signed certificates. | Met | Directory connections trust only the configured CA file of that connection (`src/Directory/Ldap/LdapClient.php`; `docs/ops/directory.md` --ca-file; `tests/Integration/Directory/LdapClientTest.php::testEachConnectionIsVerifiedAgainstItsOwnCa`); PostgreSQL sslrootcert documented in `docs/ops/database.md` |
| V12.3.5 | 3 | Verify that services communicating internally within a system (intra-service communications) use strong authentication to ensure that each endpoint is verified. Strong authentication methods, such as TLS client authentication, must be employed to ensure identity, using public-key infrastructure and mechanisms that are resistant to replay attacks. For microservice architectures, consider using a service mesh to simplify certificate management and enhance security. | Out of scope | |
