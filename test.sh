set -xueo pipefail
cd "$(dirname $0)"; source "project.properties"

$docker rm -f "${SERVICE_NAME}-test" || true

#  -e AUTH_LDAP_DOMAIN='test.local' \
#  -e AUTH_TIMEOUT_LDAP=5 \
#  -e AUTH_HASH_SALT='change-me-16chars-min' \

$docker run -d  \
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

curl -u 'test1@test.local:Passw0rd!' http://$test_host:$test_port/auth -D-
