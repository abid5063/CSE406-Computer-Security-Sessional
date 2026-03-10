#!/bin/bash
# Usage: ./run.sh

TARGET_IP="192.168.1.105"
# TARGET_IP="127.0.0.1"
TARGET_PORT="8081"

if [[ -z "$TARGET_IP" || -z "$TARGET_PORT" ]]; then
    echo "Usage: $0 <target_ip> <target_port>"
    exit 1
fi

sudo python3 test.py "$TARGET_IP" "$TARGET_PORT" -t 1000
