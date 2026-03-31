#!/bin/bash
set -e
mkdir -p /app/db /app/certs/clients /app/keys
exec uvicorn main:app --host 0.0.0.0 --port 8000 --ws websockets
