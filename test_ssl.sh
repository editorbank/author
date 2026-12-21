set -xueo pipefail
cd "$(dirname $0)"; source "project.properties"
ldaps_pod="smblds-test"

$docker rm -f "${SERVICE_NAME}-test" || true

#ниже строка добывает сертификат сервера, но не цепочку с CA, это не подходит для подсовывания вместо CA
#echo | openssl s_client -showcerts -connect localhost:8636 2>/dev/null \
#  | sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p' > ./ca.pem.bak

# добываем ca.pem для его мапинга в тестовый контейнер
$docker cp "${ldaps_pod}":/var/lib/samba/private/tls/ca.pem ./ca.pem.tmp

# добываем имя машины с AD и делаем, ассоциируем его со своим внешним IP и делаем файл /etc/hosts для его мапинга в тестовый контейнер
ldaps_host="$($docker exec "${ldaps_pod}" uname -n).test.local"
echo "$test_host $ldaps_host" >./hosts.tmp


# мапим ca.pem и /etc/hosts, в url пишем $ldaps_host на который выпущен сертификат, включаем проверку сертификатов
$docker run -d  \
  -e AUTH_LDAP_URL=ldaps://$ldaps_host:8636 \
  -e AUTH_LDAP_CA_FILE="/ca.pem" \
  -e AUTH_LDAP_CERT_VERIFICATION=yes \
  -v ./ca.pem.tmp:"/ca.pem" \
  -v ./hosts.tmp:"/etc/hosts" \
  -e AUTH_LDAP_BASE_DN='DC=test,DC=local' \
  -e AUTH_LDAP_GROUPS='CN=group1,CN=Users,DC=test,DC=local' \
  -e CACHE_OK_SIZE=1 \
  -e CACHE_OK_TTL=60 \
  -e AUTH_HASH_SALT='0123456789abcdef' \
  \
  -e LOG_LEVEL='WARNING' \
  -e LDAP3_LOG_LEVEL='OFF' \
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