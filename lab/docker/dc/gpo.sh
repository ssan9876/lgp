#!/bin/bash
# gpo.sh <samba-tool gpo subcommand and args>   with lab credentials
exec samba-tool gpo "$@" -U Administrator --password="$ADMIN_PASS" -H ldap://dc01.corp.example.com
