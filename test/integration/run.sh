#!/usr/bin/env bash
# End-to-end test: OpenLDAP + ldap-radius (built from source) + radclient.
# Usage: test/integration/run.sh        (KEEP=1 to leave the stack running)
set -euo pipefail

cd "$(dirname "$0")/../.."

# Don't clash with a running demo stack or local services on 1812/9812.
export RADIUS_PORT="${RADIUS_PORT:-127.0.0.1:0}"
export HTTP_PORT="${HTTP_PORT:-127.0.0.1:0}"
compose=(docker compose -p ldap-radius-it -f deploy/docker-compose.yml --profile test)

SERVER=ldap-radius
SECRET=testing123
pass=0
fail=0

cleanup() {
	if [[ $fail -gt 0 ]]; then
		echo "--- ldap-radius logs ---"
		"${compose[@]}" logs --no-color ldap-radius | tail -n 100 || true
	fi
	if [[ "${KEEP:-0}" != 1 ]]; then
		"${compose[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
	fi
}
trap cleanup EXIT

in_client() { "${compose[@]}" exec -T client "$@"; }

# radclient <type> <attribute list> [secret]: prints radclient output, never fails.
radclient() {
	echo "$2" | in_client radclient -x -t 1 -r 1 "$SERVER:1812" "$1" "${3:-$SECRET}" 2>&1 || true
}

# raw <user> <password> <with Message-Authenticator 0|1>
raw() { in_client perl /tests/rawradius.pl "$SERVER" 1812 "$SECRET" "$1" "$2" "$3" 2>&1 || true; }

# http <path>: plain HTTP/1.0 GET via bash /dev/tcp (no curl in the client image).
http() {
	# shellcheck disable=SC2016 # $1 expands inside the container shell
	in_client bash -c 'exec 3<>/dev/tcp/'"$SERVER"'/9812 && printf "GET %s HTTP/1.0\r\nHost: test\r\n\r\n" "$1" >&3 && cat <&3' _ "$1" 2>&1 || true
}

# check <name> <output> <pattern>... : every pattern (grep -E) must match; "!pattern" must not.
check() {
	local name=$1 out=$2 ok=1 p
	shift 2
	for p in "$@"; do
		if [[ $p == '!'* ]]; then
			grep -qE -- "${p:1}" <<<"$out" && ok=0
		else
			grep -qE -- "$p" <<<"$out" || ok=0
		fi
	done
	if [[ $ok == 1 ]]; then
		echo "PASS  $name"
		pass=$((pass + 1))
	else
		echo "FAIL  $name"
		# shellcheck disable=SC2001
		sed 's/^/      | /' <<<"$out"
		fail=$((fail + 1))
	fi
}

echo "Starting stack ..."
"${compose[@]}" up -d --build --wait --quiet-pull

MA='Message-Authenticator = 0x00'

out=$(radclient auth "User-Name = alice, User-Password = alice-password, $MA")
check "alice accepted with VLAN 20 attributes" "$out" \
	'Received Access-Accept' 'Tunnel-Type(:0)? = VLAN' 'Tunnel-Medium-Type(:0)? = IEEE-802' \
	'Tunnel-Private-Group-Id(:0)? = "20"' 'Filter-Id = "staff"' 'Class = ' 'Message-Authenticator = '

out=$(radclient auth "User-Name = alice, User-Password = wrong-password, $MA")
check "alice rejected with wrong password" "$out" 'Received Access-Reject' '!Tunnel-'

out=$(raw alice "" 1)
check "empty password rejected" "$out" 'Received Access-Reject'

out=$(radclient auth "User-Name = \"*\", User-Password = alice-password, $MA")
check "username '*' rejected" "$out" 'Received Access-Reject'

out=$(radclient auth "User-Name = \"alice)(uid=*\", User-Password = alice-password, $MA")
check "filter injection rejected" "$out" 'Received Access-Reject'

out=$(radclient auth "User-Name = carol, User-Password = carol-password, $MA")
check "carol rejected (not in required_groups)" "$out" 'Received Access-Reject'

out=$(radclient auth "User-Name = bob, User-Password = bob-password, $MA")
check "bob accepted with default rule (VLAN 99)" "$out" \
	'Received Access-Accept' 'Tunnel-Private-Group-Id(:0)? = "99"' '!Filter-Id'

out=$(radclient auth "User-Name = nobody, User-Password = x, $MA")
check "unknown user rejected" "$out" 'Received Access-Reject'

out=$(radclient status "$MA")
check "Status-Server answered" "$out" 'Received Access-Accept'

out=$(raw alice alice-password 1)
check "raw request with Message-Authenticator accepted (control)" "$out" 'Received Access-Accept'

out=$(raw alice alice-password 0)
check "request without Message-Authenticator dropped" "$out" 'No reply'

out=$(radclient auth "User-Name = alice, User-Password = alice-password, $MA" wrong-secret)
check "wrong shared secret dropped" "$out" 'No reply' '!Received'

out=$(http /healthz)
check "/healthz returns 200" "$out" '^HTTP/1\.[01] 200'

out=$(http /readyz)
check "/readyz returns 200" "$out" '^HTTP/1\.[01] 200'

out=$(http /metrics)
check "/metrics exposes counters" "$out" '^HTTP/1\.[01] 200' \
	'ldap_radius_requests_total\{result="accept"\} [1-9]' \
	'ldap_radius_requests_total\{result="reject"\} [1-9]' \
	'ldap_radius_requests_total\{result="drop"\} [1-9]' \
	'ldap_radius_auth_duration_seconds_count' 'ldap_radius_ldap_errors_total'

echo
echo "$pass passed, $fail failed"
[[ $fail -eq 0 ]]
