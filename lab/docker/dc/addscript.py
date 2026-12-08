#!/usr/bin/env python3
"""addscript.py <gpo-guid> <Machine|User> <Startup|Shutdown|Logon|Logoff> <script-file>
Adds a script to a GPO the way GPMC does: copy into <scope>/Scripts/<phase>/, list it in a
UTF-16LE scripts.ini, add the Scripts CSE to the extension names and bump the version."""
import os, re, shutil, sys
import ldb
from samba.samdb import SamDB
from samba.param import LoadParm
from samba.auth import system_session

guid, scope, phase, src = sys.argv[1].upper(), sys.argv[2], sys.argv[3], sys.argv[4]
CRLF = chr(13) + chr(10)
lp = LoadParm(); lp.load_default()
db = SamDB(url="/var/lib/samba/private/sam.ldb", session_info=system_session(), lp=lp)
base = str(db.domain_dn())
gpo = "/var/lib/samba/sysvol/corp.example.com/Policies/" + guid
folder = os.path.join(gpo, scope, "Scripts", phase)
os.makedirs(folder, exist_ok=True)
shutil.copy(src, folder)
ini = os.path.join(gpo, scope, "Scripts", "scripts.ini")
text = "[%s]%s0CmdLine=%s%s0Parameters=%s" % (phase, CRLF, os.path.basename(src), CRLF, CRLF)
open(ini, "wb").write(b"\xff\xfe" + text.encode("utf-16-le"))

dn = "CN=%s,CN=Policies,CN=System,%s" % (guid, base)
r = db.search(dn, scope=ldb.SCOPE_BASE, attrs=["versionNumber"])
ver = int(r[0]["versionNumber"][0])
ver = ver + 1 if scope == "Machine" else ver + 65536
attr = "gPCMachineExtensionNames" if scope == "Machine" else "gPCUserExtensionNames"
cur = db.search(dn, scope=ldb.SCOPE_BASE, attrs=[attr])
exts = str(cur[0][attr][0]) if attr in cur[0] else ""
scripts = "[{42B5FAAE-6536-11D2-AE5A-0000F87571E3}{40B6664F-4972-11D1-A7CA-0000F87571E3}]"
if "42B5FAAE" not in exts.upper():
    exts = "".join(sorted(re.findall(r"\[[^]]*\]", exts) + [scripts], key=str.upper))
m = ldb.Message(); m.dn = ldb.Dn(db, dn)
m["versionNumber"] = ldb.MessageElement(str(ver), ldb.FLAG_MOD_REPLACE, "versionNumber")
m[attr] = ldb.MessageElement(exts, ldb.FLAG_MOD_REPLACE, attr)
db.modify(m)
open(os.path.join(gpo, "GPT.INI"), "w").write("[General]" + CRLF + "Version=%d" % ver + CRLF)
print("version", ver, exts)
