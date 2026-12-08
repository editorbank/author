set -xueo pipefail
cd "$(dirname $0)"; source "project.properties"

$docker rm -f "${SERVICE_NAME}-test" || true


$docker run -d --rm \
  -e AUTH_LDAP_URL=ldap://$test_host:8389 \
  -e AUTH_LDAP_BASE_DN='DC=test,DC=local' \
  -e AUTH_LDAP_GROUPS='CN=group1,OU=Groups,DC=test,DC=local' \
  -e AUTH_TIMEOUT_LDAP=5 \
  -e AUTH_HASH_SALT='change-me-16chars-min' \
  -e AUTH_LDAP_DOMAIN='test.local' \
  \
  -p $test_port:${SERVICE_PORT} \
  --name "${SERVICE_NAME}-test"  \
  $BUILD_IMAGE \
  "$@"

# Ожидаем поднятия контейнера
sleep 1; until curl -f http://$test_host:$test_port/health >/dev/null 2>&1; do sleep 1; done

curl -u 'test1:Passw0rd!' http://$test_host:$test_port/auth -D-
