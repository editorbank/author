# Проверка выполнения тестового поискового запроса
# необходимо предварительно установить ldap-utils
# sudo apt install ldap-utils
cd "$(dirname $0)"; source "./project.properties"
set -xueo pipefail

user='administrator'
pass="$ADMINPASS"

#ldaplogin="$user@$REALM"
ldaplogin="$DOMAIN\\$user"

memberOf='CN=Administrators,CN=Builtin,DC=test,DC=local'
#memberOf='Administrators'

#attributes='*' # все атрибуты
#attributes='1.1' # без возвращения результата
attributes=(sAMAccountName memberOf) # список атрибутов
#attributes='dn' # dn выводится всегда


ldapsearch -x -H ldap://localhost:$ldap_port \
  -D "$ldaplogin" \
  -w "$pass" \
  -b 'DC=test,DC=local' \
  -LLL \
  "(&(objectClass=user)(sAMAccountName=$user)(memberOf=$memberOf))" "${attributes[@]}" \
 | grep -vE '^#|^$' # без комментариев и пустых строк