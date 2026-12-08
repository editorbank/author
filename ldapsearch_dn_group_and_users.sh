# список dn тестовой группы и пользователей
# необходимо предварительно установить ldap-utils
# sudo apt install ldap-utils
cd "$(dirname $0)"; source "./project.properties"
set -xueo pipefail

user='test1'
pass="$ADMINPASS"
ldaplogin="$user@$REALM"
#ldaplogin="$DOMAIN\\$user"

ldapsearch -x -H ldap://localhost:$ldap_port \
  -D "$ldaplogin" \
  -w "$pass" \
  -b 'DC=test,DC=local' \
  -LLL \
  "(& (objectClass=group) (sAMAccountName=group1) )" 'member' \
 | grep -vE '^#|^$'