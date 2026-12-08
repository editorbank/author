set -xueo pipefail
cd "$(dirname $0)"; source "./project.properties"

$docker rm -f smblds||true

$docker run --name smblds \
  -p $ldap_port:389 \
  -p $ldaps_port:636 \
  -e REALM="$REALM" \
  -e DOMAIN="$DOMAIN" \
  -e ADMINPASS="$ADMINPASS" \
  -e INSECURE_LDAP=true \
  -d docker.io/smblds/smblds:latest

# Ожидаем поднятия контейнера
sleep 2; until $docker exec smblds samba-tool user list >/dev/null 2>&1; do sleep 2; done
#sleep 2; until $docker exec smblds /healthcheck.sh >/dev/null 2>&1; do sleep 2; done # не достаточен


# Проврка состояния базы
$docker exec smblds samba-tool dbcheck

# Создание тестовых пользователей и групп
$docker exec smblds samba-tool user create test1 "$ADMINPASS"
$docker exec smblds samba-tool user create test2 "$ADMINPASS"
$docker exec smblds samba-tool group create group1
$docker exec smblds samba-tool group addmembers group1 test1,test2
