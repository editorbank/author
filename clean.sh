cd $(dirname $0)
rm -rf \
  ./.venv \
  ./__pycache__/ \
  ./.pytest_cache/

find . -name '*.tmp' -type f -delete
find . -name '*.log' -type f -delete
find . -name '*.pyc' -type f -delete
find . -name __pycache__ -type d -delete