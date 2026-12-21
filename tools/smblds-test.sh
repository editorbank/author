set -xueo pipefail
cd "$(dirname $0)"; source "../project.properties"
pod_name="$(basename ${0%.sh})"

$docker rm -f "${pod_name}"||true

$docker run --name "${pod_name}" \
  -p 8389:389 \
  -p 8636:636 \
  -e REALM=TEST.LOCAL \
  -e DOMAIN=TEST \
  -e ADMINPASS='Passw0rd!' \
  -e INSECURE_LDAP=true \
  -d docker.io/smblds/smblds:latest

# Ожидаем поднятия контейнера
sleep 2; until $docker exec "${pod_name}" samba-tool dbcheck >/dev/null 2>&1; do sleep 2; done
#sleep 2; until $docker exec smblds /healthcheck.sh >/dev/null 2>&1; do sleep 2; done # не достаточен

# Создание тестовых пользователей и групп
$docker exec "${pod_name}" samba-tool user create test1 'Passw0rd!'
$docker exec "${pod_name}" samba-tool user create test2 'Passw0rd!'
$docker exec "${pod_name}" samba-tool group create group1
$docker exec "${pod_name}" samba-tool group addmembers group1 test1,test2
