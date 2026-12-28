set -xueo pipefail
cd "$(dirname $0)"; source "../project.properties"
service_name="$(basename ${0%.sh})"

$docker rm -f "${service_name}" || true

$docker run -d \
  -v ./www:/wd \
  -w /wd \
  -p 8888:8888 \
  --name "${service_name}"  \
  registry.astralinux.ru/library/astra/ubi18-python311:latest \
  python3 -m http.server 8888
echo OK
