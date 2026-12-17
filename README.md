# API Access Control Tester (BOLA/IDOR)

A Python tool that checks whether one user can read another user's data.
Tested against a local OWASP Juice Shop instance.

## Usage
    pip install requests
    export A_EMAIL=... A_PASS=... B_EMAIL=... B_PASS=...
    python3 api_access_control_tester.py

Use only on applications you own or are authorized to test.

## Sample report

![BOLA test report](report.png)
