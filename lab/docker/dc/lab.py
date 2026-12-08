#!/usr/bin/env python3
"""Lab helpers for what samba-tool cannot do: GPO security filtering and WMI filters.

  lab.py secfilter <gpo-guid> <computer-name>   only <computer> gets "Apply Group Policy"
  lab.py secreset  <gpo-guid>                   Authenticated Users apply again
  lab.py wmi       <gpo-guid> <WQL query>       attach a root/LinuxGP WMI filter
  lab.py wmiclear  <gpo-guid>
"""
import sys, uuid
import ldb
from samba.samdb import SamDB
from samba.param import LoadParm
from samba.auth import system_session
from samba.ndr import ndr_unpack, ndr_pack
from samba.dcerpc import security

BS = chr(92)
APPLY = "edacfd8f-ffb3-11d1-b41d-00a0c968f939"
lp = LoadParm(); lp.load_default()
db = SamDB(url="/var/lib/samba/private/sam.ldb", session_info=system_session(), lp=lp)
base = str(db.domain_dn())
domsid = db.get_domain_sid()

def gpo_dn(guid):
    return "CN=%s,CN=Policies,CN=System,%s" % (guid.upper(), base)

def get_sddl(dn):
    r = db.search(dn, scope=ldb.SCOPE_BASE, attrs=["nTSecurityDescriptor"])
    return ndr_unpack(security.descriptor, r[0]["nTSecurityDescriptor"][0]).as_sddl(security.dom_sid(domsid))

def set_sddl(dn, sddl):
    sd = security.descriptor.from_sddl(sddl, security.dom_sid(domsid))
    m = ldb.Message(); m.dn = ldb.Dn(db, dn)
    m["nTSecurityDescriptor"] = ldb.MessageElement(ndr_pack(sd), ldb.FLAG_MOD_REPLACE, "nTSecurityDescriptor")
    db.modify(m, controls=["sd_flags:1:4"])

def add_dacl(sddl, aces):
    # ACEs go at the end of the DACL, before the SACL ("S:") if there is one.
    i = sddl.find("S:")
    return sddl + aces if i < 0 else sddl[:i] + aces + sddl[i:]

cmd, guid = sys.argv[1], sys.argv[2]
dn = gpo_dn(guid)
if cmd == "secfilter":
    comp = sys.argv[3]
    r = db.search(base, expression="(sAMAccountName=%s$)" % comp, attrs=["objectSid"])
    sid = str(ndr_unpack(security.dom_sid, r[0]["objectSid"][0]))
    sddl = get_sddl(dn)
    sddl = sddl.replace("(OA;CI;CR;%s;;AU)" % APPLY, "")
    set_sddl(dn, add_dacl(sddl, "(A;CI;RPLCLORC;;;%s)(OA;CI;CR;%s;;%s)" % (sid, APPLY, sid)))
elif cmd == "secreset":
    sddl = get_sddl(dn)
    if "(OA;CI;CR;%s;;AU)" % APPLY not in sddl:
        set_sddl(dn, add_dacl(sddl, "(OA;CI;CR;%s;;AU)" % APPLY))
elif cmd == "wmi":
    query = sys.argv[3]
    fid = "{%s}" % str(uuid.uuid4()).upper()
    ns = "root" + BS + "LinuxGP"
    # GPMC's msWMI-Parm2: <count>; then per query <len(lang)>;<len(ns)>;<len(query)>;<lang>;<ns>;<query>;
    # with lengths in UTF-16 code units.
    units = lambda s: len(s.encode("utf-16-le")) // 2
    parm2 = "1;3;%d;%d;WQL;%s;%s;" % (units(ns), units(query), ns, query)
    fdn = "CN=%s,CN=SOM,CN=WMIPolicy,CN=System,%s" % (fid, base)
    db.add({"dn": fdn, "objectClass": "msWMI-Som", "msWMI-ID": fid, "msWMI-Name": "Lab filter",
            "msWMI-Parm2": parm2, "msWMI-Author": "Administrator@CORP.EXAMPLE.COM",
            "msWMI-ChangeDate": "20261208000000.000000-000", "msWMI-CreationDate": "20261208000000.000000-000"})
    m = ldb.Message(); m.dn = ldb.Dn(db, dn)
    m["gPCWQLFilter"] = ldb.MessageElement("[corp.example.com;%s;0]" % fid, ldb.FLAG_MOD_REPLACE, "gPCWQLFilter")
    db.modify(m)
    print(fid, parm2)
elif cmd == "wmiclear":
    m = ldb.Message(); m.dn = ldb.Dn(db, dn)
    m["gPCWQLFilter"] = ldb.MessageElement([], ldb.FLAG_MOD_DELETE, "gPCWQLFilter")
    db.modify(m)
elif cmd == "fixext":
    # samba-tool gpo load writes "[{cse}]" without the tool GUID that GPMC always adds;
    # SSSD 2.9's GPO access control crashes on that. Write what GPMC writes.
    m = ldb.Message(); m.dn = ldb.Dn(db, dn)
    m["gPCMachineExtensionNames"] = ldb.MessageElement("[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]", ldb.FLAG_MOD_REPLACE, "gPCMachineExtensionNames")
    m["gPCUserExtensionNames"] = ldb.MessageElement([], ldb.FLAG_MOD_REPLACE, "gPCUserExtensionNames")
    db.modify(m)
print(cmd, "ok")
