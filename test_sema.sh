set -xueo pipefail
cd "$(dirname $0)"; source "project.properties"

$docker rm -f "${SERVICE_NAME}-test" || true

$docker run -d  \
  -e AUTH_SEMA_CREATE_URL="http://$test_host:8888/session.json" \
  -e AUTH_SEMA_API_KEY="SEMA_API_KEY" \
  -e AUTH_SEMA_META_GROUPS="true" \
  -e AUTH_SEMA_METHOD="GET" \
  \
  -e AUTH_LDAP_URL=ldap://$test_host:8389 \
  -e AUTH_LDAP_BASE_DN='DC=test,DC=local' \
  -e AUTH_LDAP_GROUPS='CN=group1,CN=Users,DC=test,DC=local' \
  -e CACHE_OK_SIZE=1 \
  -e CACHE_OK_TTL=60 \
  \
  -e LOG_LEVEL='DEBUG' \
  \
  -p $test_port:${SERVICE_PORT} \
  --name "${SERVICE_NAME}-test"  \
  $BUILD_IMAGE \
  "$@"

# Ожидаем поднятия контейнера
sleep 1; until curl -f http://$test_host:$test_port/health >/dev/null 2>&1; do sleep 1; done

curl -f -u 'test1@test.local:Passw0rd!' http://$test_host:$test_port/basic -D-
echo
curl -f -u 'test1@test.local:Passw0rd!' http://$test_host:$test_port/basic -D-
echo
echo OK
