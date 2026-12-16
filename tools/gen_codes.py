#!/usr/bin/env python3
"""Generate norn-trace data/error-codes.yaml from downloaded Microsoft docs.
Usage: python3 -I gen_codes.py DL_DIR JSON_DIR OUT_YAML
Only entries literally present in the fetched pages are emitted."""
import html
import json
import re
import sys

DL, JS, OUT = sys.argv[1], sys.argv[2], sys.argv[3]
RETRIEVED = "2026-12-16"

SOURCES = {
    "ms-intune-app-install": ("Intune app installation error codes", "https://learn.microsoft.com/en-us/troubleshoot/mem/intune/app-management/app-install-error-codes"),
    "ms-msi-exit": ("MsiExec.exe and InstMsi.exe error messages", "https://learn.microsoft.com/en-us/windows/win32/msi/error-codes"),
    "ms-wu-reference": ("Windows Update error code list by component", "https://learn.microsoft.com/en-us/windows/deployment/update/windows-update-error-reference"),
    "ms-wu-common": ("Common Windows Update errors", "https://learn.microsoft.com/en-us/troubleshoot/windows-client/installing-updates-features-roles/common-windows-update-errors"),
    "ms-mdm-registration": ("MDM registration error values (MDMRegistration.h)", "https://learn.microsoft.com/en-us/windows/win32/mdmreg/mdm-registration-constants"),
    "ms-intune-win-enroll": ("Troubleshooting Windows device enrollment problems in Intune", "https://learn.microsoft.com/en-us/troubleshoot/mem/intune/device-enrollment/troubleshoot-windows-enrollment-errors"),
    "ms-syserr-0-499": ("System Error Codes (0-499)", "https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--0-499-"),
    "ms-syserr-500-999": ("System Error Codes (500-999)", "https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--500-999-"),
    "ms-syserr-1000-1299": ("System Error Codes (1000-1299)", "https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--1000-1299-"),
    "ms-syserr-1300-1699": ("System Error Codes (1300-1699)", "https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--1300-1699-"),
    "ms-wininet": ("WinINet error codes", "https://learn.microsoft.com/en-us/windows/win32/wininet/wininet-errors"),
    "ms-winget": ("WinGet return codes (winget-cli doc/windows/package-manager/winget/returnCodes.md)", "https://github.com/microsoft/winget-cli/blob/master/doc/windows/package-manager/winget/returnCodes.md"),
    "ms-erref-hresult": ("[MS-ERREF] 2.1.1 HRESULT Values", "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/705fb797-2175-4a90-b5a3-3918024b10b8"),
}

entries = []  # dicts: code(u32), name, text, source, category


def u32(v):
    return v & 0xFFFFFFFF


def add(code, name, text, source, category):
    text = " ".join(str(text).split())
    name = " ".join(str(name).split())
    if not text and not name:
        return
    entries.append({"code": u32(code), "name": name, "text": text, "source": source, "category": category})


def load(n):
    with open(f"{JS}/{n}.json", encoding="utf-8") as f:
        return json.load(f)


def raw(n):
    with open(f"{DL}/{n}", encoding="utf-8", errors="replace") as f:
        return f.read()


HEX = re.compile(r"0x[0-9A-Fa-f]{1,8}")

# Intune app install (all tables; platform from heading)
for t in load("appcodes")["tables"]:
    plat = t["head"].replace(" installation errors", "").strip() or "Other"
    for r in t["rows"][1:]:
        if len(r) >= 4 and HEX.fullmatch(r[0].strip()):
            msg, desc = r[2], r[3]
            text = msg if msg and msg != "(client error)" and len(msg) <= len(desc or msg) else desc
            if msg and desc and msg != "(client error)":
                text = f"{msg} {desc}" if len(msg) < 200 else msg
            add(int(r[0], 16), "", text, "ms-intune-app-install", f"intune-app ({plat})")

# MSI
for r in load("msi")["tables"][0]["rows"][1:]:
    if len(r) >= 3 and r[1].strip().isdigit():
        add(int(r[1]), r[0], r[2], "ms-msi-exit", "msi")

# WU reference
for t in load("wu")["tables"]:
    for r in t["rows"][1:]:
        if len(r) >= 3 and HEX.fullmatch(r[0].strip()):
            add(int(r[0], 16), r[1], r[2], "ms-wu-reference", "windows-update")

# WU common (heading is the code)
for t in load("wu-common")["tables"]:
    h = t["head"].strip()
    m = HEX.search(h)
    if not m:
        continue
    for r in t["rows"][1:]:
        if len(r) >= 2:
            desc = r[1] if r[1] != "NA" else ""
            mit = r[2] if len(r) > 2 else ""
            add(int(m.group(0), 16), r[0], (desc + (" Mitigation: " + mit[:300] if mit else "")).strip(), "ms-wu-common", "windows-update")

# <strong>NAME</strong> ... <p>VALUE</p> ... <p>TEXT</p> lists (mdmreg, system error codes, wininet)
DL_RE = re.compile(
    r"<strong>([A-Z][A-Z0-9_]+)</strong></p>\s*</dt>\s*<dd>\s*<dl>\s*<dt>\s*<p>([^<]+)</p>\s*</dt>\s*<dt>\s*(.*?)</dt>",
    re.S,
)
SYS_RE = re.compile(r"<strong>([A-Z][A-Z0-9_]+)</strong></p>\s*<p>(\d+) \(0x[0-9A-Fa-f]+\)</p>\s*<p>(.*?)</p>", re.S)


def strip_tags(s):
    s = re.sub(r"<p><strong>Windows 8\.1:</strong>.*?</p>", "", s, flags=re.S)
    return html.unescape(re.sub(r"<[^>]+>", " ", s))


for fn, src, cat in [("mdmreg.html", "ms-mdm-registration", "mdm-enrollment"), ("wininet.html", "ms-wininet", "wininet")]:
    for name, val, text in DL_RE.findall(raw(fn)):
        val = val.strip()
        try:
            code = int(val, 16) if val.lower().startswith("0x") else int(val)
        except ValueError:
            continue
        add(code, name, strip_tags(text), src, cat)

for fn, src in [("sys0.html", "ms-syserr-0-499"), ("sys500.html", "ms-syserr-500-999"), ("sys1000.html", "ms-syserr-1000-1299"), ("sys1300.html", "ms-syserr-1300-1699")]:
    for name, val, text in SYS_RE.findall(raw(fn)):
        add(int(val), name, strip_tags(text), src, "win32")

# Windows enrollment troubleshooting (codes in headings)
_enroll = raw("enroll.html")
_parts = re.split(r'<h2 id="[^"]+">', _enroll)[1:]
for part in _parts:
    htext = html.unescape(part.split("<", 1)[0].strip())
    m = re.search(r"(?:0x)?(8[0-9A-Fa-f]{7})", htext)
    if m:
        add(int(m.group(1), 16), "", htext, "ms-intune-win-enroll", "mdm-enrollment")
    for sub in re.findall(r'<h3 id="[^"]+">([^<]+)', part):
        m2 = re.search(r"(?:0x)?(8[0-9A-Fa-f]{7})", sub)
        if m2:
            add(int(m2.group(1), 16), "", html.unescape(sub.strip()), "ms-intune-win-enroll", "mdm-enrollment")
    if not m:
        body = html.unescape(re.sub(r"<[^>]+>", " ", part))
        for c in sorted(set(x.lower() for x in re.findall(r"0x8018[0-9A-Fa-f]{4}\b", body))):
            add(int(c, 16), "", f"{htext} (code appears in this section of the troubleshooting article)", "ms-intune-win-enroll", "mdm-enrollment")

# WinGet return codes (markdown table)
for line in raw("winget-rc.html").splitlines():
    m = re.match(r"\|\s*(0x[0-9A-Fa-f]{8})\s*\|\s*(-?\d+)\s*\|\s*([A-Z0-9_]+)\s*\|\s*(.*?)\s*\|\s*$", line)
    if m:
        add(int(m.group(1), 16), m.group(3), m.group(4), "ms-winget", "winget")

# MS-ERREF HRESULTs: only facilities relevant for endpoint management
KEEP = ("0x8000", "0x8001", "0x8002", "0x8003", "0x8004", "0x8007", "0x8009", "0x800B", "0x800F", "0x8010", "0x8028", "0x8029", "0x8031", "0x8032", "0x8034")
for r in load("hresult-values")["tables"][0]["rows"][1:]:
    if len(r) < 2:
        continue
    m = re.match(r"(0x[0-9A-Fa-f]{8})\s+([A-Za-z0-9_]+)", r[0])
    if m and m.group(1)[:6].upper().replace("0X", "0x") in KEEP:
        add(int(m.group(1), 16), m.group(2), r[1], "ms-erref-hresult", "hresult")

# PSAppDeployToolkit exit codes (literal texts, verified against the fetched page)
SOURCES["psadt-exit"] = ("PSAppDeployToolkit Exit Codes", "https://psappdeploytoolkit.com/docs/reference/exit-codes")
_ps = " ".join(re.sub(r"<[^>]+>", " ", raw("psadt4.html")).split())
for code, text in [
    (60001, "An error occurred in Invoke-AppDeployToolkit.ps1 . Check your script syntax use."),
    (60008, "Failure when importing the module or opening a new session."),
    (60010, "Invoke-AppDeployToolkit.exe failed before PowerShell.exe process could be launched."),
    (60011, "Invoke-AppDeployToolkit.exe failed to execute the PowerShell.exe process."),
]:
    assert text in _ps, text
    add(code, "PSADT_" + str(code), text.replace(" .", "."), "psadt-exit", "psadt")

# dedupe exact (code, source)
seen = set()
uniq = []
for e in entries:
    k = (e["code"], e["source"], e["name"])
    if k in seen:
        continue
    seen.add(k)
    uniq.append(e)
uniq.sort(key=lambda e: (e["code"], e["source"]))


def q(s):
    return json.dumps(s, ensure_ascii=False)


with open(OUT, "w", encoding="utf-8") as f:
    f.write("# norn-trace error code database. GENERATED from Microsoft documentation pages retrieved " + RETRIEVED + ".\n")
    f.write("# Every entry was extracted literally from the page given by its `source`. Do not add unsourced entries.\n")
    f.write("# Generator: tools/gen_codes.py (kept outside the binary).\n")
    f.write("sources:\n")
    for k, (title, url) in SOURCES.items():
        f.write(f"  {k}: {{ title: {q(title)}, url: {q(url)}, retrieved: \"{RETRIEVED}\" }}\n")
    f.write("codes:\n")
    for e in uniq:
        signed = e["code"] - (1 << 32) if e["code"] >= 0x80000000 else e["code"]
        f.write(f"  - {{ hex: \"0x{e['code']:08X}\", dec: {signed}, name: {q(e['name'])}, text: {q(e['text'])}, cat: {q(e['category'])}, src: {e['source']} }}\n")

from collections import Counter
c = Counter(e["source"] for e in uniq)
print(len(uniq), "entries;", len({e['code'] for e in uniq}), "distinct codes")
for k, v in sorted(c.items()):
    print(" ", k, v)

# Facilities (MS-ERREF 2.1 HRESULT) for generic decoding
fac = []
for r in load("hresult")["tables"][1]["rows"][1:]:
    m = re.match(r"(FACILITY_[A-Z0-9_]+)\s+(\d+)", r[0])
    if m:
        fac.append((int(m.group(2)), m.group(1), " ".join(r[1].split())))
with open(OUT, "a", encoding="utf-8") as f:
    f.write("# Facilities: [MS-ERREF] 2.1 HRESULT, https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/0642cb2f-2075-4469-918c-4441e69c548a\n")
    f.write("facilities:\n")
    for num, name, text in sorted(set(fac)):
        f.write(f"  - {{ num: {num}, name: {q(name)}, text: {q(text)} }}\n")
print(len(fac), "facilities")
