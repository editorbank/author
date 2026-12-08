cd "$(dirname $0)"; source "./project.properties"
set -xueo pipefail

$docker exec smblds $*
