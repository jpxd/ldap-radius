# ldap-radius

A small RADIUS server that authenticates users against LDAP (OpenLDAP, Active Directory, …).
Point your Wi-Fi access points, switches or VPN gateways at it, and users log in with their directory password.
Group membership can control access and can assign VLANs.

Single static binary, single YAML file (or only env vars), distroless Docker image.

## Features

- RADIUS PAP over UDP (`Access-Request`, `Status-Server`)
- LDAP search with a service account (or anonymous), then a bind as the user. Supports `ldaps://`, StartTLS and a custom CA.
- Usernames are escaped before they go into the LDAP filter, so filter injection does not work
- Optional `required_groups`: users must be in at least one of them
- Reply attributes per group (first match wins): VLAN (`Tunnel-*`), `Filter-Id`, `Class`
- Per-client shared secrets, matched by source IP/CIDR (the most specific match wins)
- BlastRADIUS mitigation: `Message-Authenticator` is required by default and every reply is signed
- `/healthz`, `/readyz` and Prometheus `/metrics`
- Structured logging (text or JSON). Passwords are never logged.

## Quickstart

### Docker

```sh
docker run -d --name ldap-radius \
  -p 1812:1812/udp -p 9812:9812 \
  -e LDAP_RADIUS_RADIUS_SECRET=changeme \
  -e LDAP_RADIUS_LDAP_URL=ldaps://ldap.example.com \
  -e LDAP_RADIUS_LDAP_BIND_DN=cn=readonly,dc=example,dc=com \
  -e LDAP_RADIUS_LDAP_BIND_PASSWORD=secret \
  -e LDAP_RADIUS_LDAP_BASE_DN=dc=example,dc=com \
  ghcr.io/jpxd/ldap-radius:2
```

For the full feature set, mount a config file instead:
`-v ./config.yaml:/etc/ldap-radius/config.yaml:ro`. The container picks up
`/etc/ldap-radius/config.yaml` automatically. See [config.example.yaml](config.example.yaml).

### Docker Compose demo

[deploy/docker-compose.yml](deploy/docker-compose.yml) starts OpenLDAP with test users and runs ldap-radius built from source:

```sh
docker compose -f deploy/docker-compose.yml up -d --build
# alice/alice-password is in "staff" and gets VLAN 20
docker run --rm --network ldap-radius_default freeradius/freeradius-server:3.2.11 \
  sh -c 'echo "User-Name=alice,User-Password=alice-password,Message-Authenticator=0x00" | radclient -x ldap-radius auth testing123'
```

## Configuration

Settings are read from YAML: `-config <path>`, or `$LDAP_RADIUS_CONFIG`, or else `./config.yaml` / `/etc/ldap-radius/config.yaml` if present. Environment variables then override them.
Without a file, the server runs on env vars alone.

| YAML key | Env var | Default | Description |
|---|---|---|---|
| `log.level` | `LDAP_RADIUS_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `log.format` | `LDAP_RADIUS_LOG_FORMAT` | `text` | `text` or `json` |
| `radius.listen` | `LDAP_RADIUS_RADIUS_LISTEN` | `:1812` | UDP listen address |
| `radius.secret` | `LDAP_RADIUS_RADIUS_SECRET` (`_FILE`) | | Shared secret for any source IP. Ignored if `clients` is set. |
| `radius.clients[]` | – | | List of `{name, cidr, secret, require_message_authenticator}`. The most specific CIDR wins. Unknown sources are dropped. |
| `radius.require_message_authenticator` | `LDAP_RADIUS_RADIUS_REQUIRE_MESSAGE_AUTHENTICATOR` | `true` | Drop requests without `Message-Authenticator`. Can be overridden per client. |
| `ldap.url` | `LDAP_RADIUS_LDAP_URL` | | **required**, `ldap://host:389` or `ldaps://host:636` |
| `ldap.start_tls` | `LDAP_RADIUS_LDAP_START_TLS` | `false` | StartTLS on `ldap://` (error with `ldaps://`) |
| `ldap.insecure_skip_verify` | `LDAP_RADIUS_LDAP_INSECURE_SKIP_VERIFY` | `false` | Skip TLS certificate verification. Don't. |
| `ldap.ca_file` | `LDAP_RADIUS_LDAP_CA_FILE` | | PEM CA bundle for the LDAP server certificate |
| `ldap.bind_dn` | `LDAP_RADIUS_LDAP_BIND_DN` | | Service account used for the search. Empty means anonymous. |
| `ldap.bind_password` | `LDAP_RADIUS_LDAP_BIND_PASSWORD` (`_FILE`) | | |
| `ldap.base_dn` | `LDAP_RADIUS_LDAP_BASE_DN` | | **required**, search base (subtree) |
| `ldap.user_filter` | `LDAP_RADIUS_LDAP_USER_FILTER` | `(uid={{username}})` | Must contain `{{username}}`. Exactly one entry must match. |
| `ldap.group_attribute` | `LDAP_RADIUS_LDAP_GROUP_ATTRIBUTE` | `memberOf` | User attribute that lists group DNs |
| `ldap.required_groups` | `LDAP_RADIUS_LDAP_REQUIRED_GROUPS` | `[]` | Group DNs, case-insensitive. The user must be in at least one. In the env var, separate DNs with `;`. |
| `ldap.timeout` | `LDAP_RADIUS_LDAP_TIMEOUT` | `5s` | Timeout per LDAP operation and total budget for one authentication |
| `http.listen` | `LDAP_RADIUS_HTTP_LISTEN` | `:9812` | Address for health and metrics. Empty disables them. |
| `reply[]` | – | | Reply rules, see below |

`_FILE` variants (`LDAP_RADIUS_RADIUS_SECRET_FILE`, `LDAP_RADIUS_LDAP_BIND_PASSWORD_FILE`) read the secret from a file, for example a Docker secret.

### Reply attributes / VLAN assignment

Rules are checked in order and the first rule whose `group` the user is in applies. `group: "*"` matches every authenticated user.

```yaml
reply:
  - group: cn=staff,ou=groups,dc=example,dc=com
    vlan: 20          # Tunnel-Type=VLAN, Tunnel-Medium-Type=IEEE-802, Tunnel-Private-Group-Id="20"
    filter_id: staff  # Filter-Id
    class: staff      # Class
  - group: cn=guests,ou=groups,dc=example,dc=com
    vlan: 30
  - group: "*"
    vlan: 99
```

Without a matching rule, the user gets a plain `Access-Accept`.

### OpenLDAP

The `memberOf` overlay must be enabled for group checks.

```yaml
ldap:
  url: ldaps://ldap.example.com
  bind_dn: cn=readonly,dc=example,dc=com
  bind_password: secret
  base_dn: ou=users,dc=example,dc=com
  user_filter: "(&(objectClass=inetOrgPerson)(uid={{username}}))"
  group_attribute: memberOf
  required_groups:
    - cn=wifi,ou=groups,dc=example,dc=com
```

### Active Directory

```yaml
ldap:
  url: ldaps://dc01.corp.example.com:636
  ca_file: /etc/ldap-radius/corp-ca.pem
  bind_dn: CN=svc-radius,OU=Service Accounts,DC=corp,DC=example,DC=com   # a UPN like svc-radius@corp.example.com works too
  # bind_password: via LDAP_RADIUS_LDAP_BIND_PASSWORD_FILE=/run/secrets/ldap_bind_password
  base_dn: DC=corp,DC=example,DC=com
  # only enabled user accounts:
  user_filter: "(&(objectCategory=person)(sAMAccountName={{username}})(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"
  group_attribute: memberOf
  required_groups:
    - CN=WiFi Users,OU=Groups,DC=corp,DC=example,DC=com
```

`memberOf` in AD lists only direct group memberships, not nested groups.

## Security notes

- **Only PAP is supported.** With PAP, the server sees the cleartext password, which it needs to bind to LDAP. MS-CHAPv2 (and so PEAP/EAP-MSCHAPv2) needs the NT hash, and plain LDAP binds can't provide it. That requires Samba/winbind or NTLM auth against AD, which is out of scope. For WPA2/3-Enterprise, use EAP-TTLS/PAP in front of this server (for example a FreeRADIUS proxy), or use it where PAP is acceptable: VPN gateways, switch/router admin logins, captive portals.
- **BlastRADIUS (CVE-2024-3596):** keep `require_message_authenticator: true`. Turn it off only for a specific legacy client that can't send `Message-Authenticator`. Every reply is signed.
- **RADIUS/UDP is not confidential.** PAP passwords are hidden only with MD5 and the shared secret. Run it only in trusted networks or over a VPN/IPsec, and use long random secrets.
- **Use TLS to LDAP** (`ldaps://` or `start_tls: true`), and leave `insecure_skip_verify` off. Otherwise passwords cross the network in cleartext during the bind.
- The service account needs read access only. Empty passwords are always rejected, which prevents unauthenticated binds.
- Requests from unknown clients, or with a bad or missing `Message-Authenticator`, are dropped silently. Rejects carry no `Reply-Message`.

## Health and metrics

HTTP server on `http.listen` (default `:9812`):

- `GET /healthz`: process is up
- `GET /readyz`: LDAP is reachable and the service bind works (cached for about 10s)
- `GET /metrics`: Prometheus metrics

| Metric | Type | Description |
|---|---|---|
| `ldap_radius_requests_total{result="accept\|reject\|drop"}` | counter | RADIUS requests by outcome |
| `ldap_radius_ldap_errors_total` | counter | LDAP errors (connection, search, bind as service account) |
| `ldap_radius_auth_duration_seconds` | histogram | Duration of the LDAP authentication |
| `go_*`, `process_*` | | Go runtime and process metrics |

The image has no shell or curl. `ldap-radius healthcheck` checks `/healthz` and is used as the Docker `HEALTHCHECK`.

## Migrating from v1

v1 used `config.gcfg` (INI). v2 uses YAML and does not read the old file.

| v1 (`config.gcfg`) | v2 (`config.yaml`) |
|---|---|
| `[radius] listen` | `radius.listen` |
| `[radius] secret` | `radius.secret` |
| `[ldap] host = 10.0.0.2:389` | `ldap.url: ldap://10.0.0.2:389` |
| `[ldap] user` | `ldap.bind_dn` (use a full DN, or a UPN on AD) |
| `[ldap] password` | `ldap.bind_password` |
| `[ldap] basedn` | `ldap.base_dn` |
| `[ldap] filter` | `ldap.user_filter` (same `{{username}}` placeholder) |
| `[ldap] secure = true` | `ldap.start_tls: true`. v1 did not verify the certificate. Set `ca_file`, or as a last resort `insecure_skip_verify: true`. |

Behaviour changes:

- `Message-Authenticator` is required by default. Old clients that don't send it are dropped (see above).
- Accounting requests are no longer answered.
- Rejects no longer include `Reply-Message: Go away!`.
- LDAP errors cause an `Access-Reject` and no longer crash the process.

## Building from source

Requires Go 1.26+.

```sh
make build        # ./ldap-radius
make test         # unit tests with -race
make lint         # go vet + golangci-lint
make docker       # local image
make integration  # docker compose: OpenLDAP + ldap-radius + radclient end-to-end tests
```

Run: `./ldap-radius -config config.yaml` (`-version` prints the version).

Releases are built by GoReleaser on `v*` tags. That produces binaries for linux/darwin/windows on amd64/arm64, and multi-arch images `ghcr.io/jpxd/ldap-radius:{version,major.minor,major,latest}`.

## License

[MIT](LICENSE)
