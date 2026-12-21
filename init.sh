set -ueo pipefail
cd $(dirname $0)
VENV_NAME=.venv
[ -d ./$VENV_NAME ] || python3 -m venv ./$VENV_NAME 
source ./$VENV_NAME/bin/activate && (
export PATH
export PYTHONHOME
export VIRTUAL_ENV
export PS1
export VIRTUAL_ENV_PROMPT
)
export PIP_REQUIRE_VIRTUALENV=1
[ ! -f ./requirements.txt -o -f ./$VENV_NAME/requirements.log ] || pip install -r ./requirements.txt >./$VENV_NAME/requirements.log
[ ! -f ./requirements-dev.txt -o -f ./$VENV_NAME/requirements-dev.log ] || pip install -r ./requirements-dev.txt >./$VENV_NAME/requirements-dev.log

echo "Запуск эмулятора AD/LDAP ..."
echo -x "\n\n" | curl -v telnet://localhost:8389 -f || ./tools/smblds-test.sh 

echo "Запуск эмулятора SeMa (Обычный веб сервер со статикой) ..."
curl -f localhost:8888 || ./tools/www8888-test.sh
echo OK