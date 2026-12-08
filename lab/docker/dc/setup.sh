#!/bin/bash
# Lab objects, same as docs/LAB.md section 2 step 4.
set -e
B="DC=corp,DC=example,DC=com"
samba-tool domain passwordsettings set --complexity=off --min-pwd-age=0 >/dev/null
samba-tool ou create "OU=Linux,$B"
samba-tool ou create "OU=Servers,OU=Linux,$B"
samba-tool group add "Linux Admins" --groupou="OU=Linux"
samba-tool user create jdoe "Passw0rd!Lab" --userou="OU=Linux" --given-name=John --surname=Doe
samba-tool user create asmith "Passw0rd!Lab" --userou="OU=Linux" --given-name=Alice --surname=Smith
samba-tool group addmembers "Linux Admins" jdoe
samba-tool user setexpiry jdoe --noexpiry; samba-tool user setexpiry asmith --noexpiry
samba-tool ou list
