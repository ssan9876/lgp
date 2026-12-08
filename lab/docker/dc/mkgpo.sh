#!/bin/bash
# mkgpo.sh <name> <link-dn|-> <policies.json>   create a GPO, load registry policies, link it.
# keyname in the JSON uses "/" as separator (converted to backslashes here).
set -e
name="$1"; dn="$2"; json="$3"
A=(-U Administrator --password="$ADMIN_PASS" -H ldap://dc01.corp.example.com)
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); [e.__setitem__("keyname", e["keyname"].replace("/", chr(92))) for e in d]; json.dump(d, open("/tmp/gpo.json","w"))' "$json"
guid=$(samba-tool gpo create "$name" "${A[@]}" 2>/dev/null | grep -o '{[0-9A-Fa-f-]*}')
samba-tool gpo load "$guid" --content=/tmp/gpo.json "${A[@]}" 2>&1 | grep -v "^WARNING" || true
python3 /lab.py fixext "$guid" >/dev/null
if [ "$dn" != "-" ]; then samba-tool gpo setlink "$dn" "$guid" "${A[@]}" >/dev/null; fi
echo "$guid"
