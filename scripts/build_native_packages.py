"""Adapt Lab 11 WiX MSI and dpkg-deb packaging to the three actual services."""
import json
import shutil
import subprocess
import sys
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parents[1]


def prepare(service, module):
    output = ROOT / "app/services" / module / "target/native"
    output.mkdir(parents=True, exist_ok=True)
    payload = output / "payload"
    payload.mkdir(exist_ok=True)
    shutil.copy2(ROOT / "app/services" / module / f"target/security-{service}-2.0.0.zip", payload / "payload.zip")
    shutil.copy2(ROOT / "deployment/package_launcher.py", payload / "launch.py")
    shutil.copy2(ROOT / "deployment/USER_GUIDE.txt", payload / "USER_GUIDE.txt")
    shutil.copy2(ROOT / "README.md", payload / "README.md")
    upgrade = str(uuid5(NAMESPACE_URL, "rita-security-" + service)).upper()
    component = str(uuid5(NAMESPACE_URL, "rita-security-component-" + service)).upper()
    files = "\n".join(f'<File Id="File{n}" Source="{escape(str(path))}" />'
                       for n, path in enumerate(sorted(payload.iterdir())))
    wxs = f'''<?xml version="1.0" encoding="UTF-8"?>
<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi">
<Product Id="*" Name="Rita Security {service}" Language="1033" Version="2.0.0" Manufacturer="Rita Abou Fares" UpgradeCode="{upgrade}">
 <Package InstallerVersion="500" Compressed="yes" InstallScope="perUser" />
 <MajorUpgrade AllowSameVersionUpgrades="yes" DowngradeErrorMessage="A newer version is installed." />
 <MediaTemplate EmbedCab="yes" />
 <Directory Id="TARGETDIR" Name="SourceDir"><Directory Id="LocalAppDataFolder"><Directory Id="VendorDir" Name="RitaSecurityServices"><Directory Id="INSTALLDIR" Name="{service}">
  <Component Id="Payload" Guid="{component}">{files}<RegistryValue Root="HKCU" Key="Software\\RitaSecurityServices\\{service}" Name="Version" Type="string" Value="2.0.0" KeyPath="yes" /></Component>
 </Directory></Directory></Directory></Directory>
 <Feature Id="ServiceFiles" Title="Service package and documentation" Level="1"><ComponentRef Id="Payload" /></Feature>
</Product></Wix>'''
    (output / "installer.wxs").write_text(wxs, encoding="utf8")
    debroot = output / "debroot"
    control = debroot / "DEBIAN"
    control.mkdir(parents=True, exist_ok=True)
    (control / "control").write_text(f"Package: rita-security-{service}\nVersion: 2.0.0\nSection: admin\nPriority: optional\nArchitecture: all\nMaintainer: Rita Abou Fares <rja62@mail.aub.edu>\nDepends: python3 (>= 3.10)\nDescription: Security {service} service package and installation guide\n", encoding="utf8")
    destination = debroot / "opt/rita-security" / service
    destination.mkdir(parents=True, exist_ok=True)
    for path in payload.iterdir():
        shutil.copy2(path, destination / path.name)
    binpath = debroot / "usr/bin"
    binpath.mkdir(parents=True, exist_ok=True)
    (binpath / ("rita-security-" + service)).write_text(f'#!/bin/sh\nexec python3 /opt/rita-security/{service}/launch.py "$@"\n', encoding="utf8", newline="\n")
    print(json.dumps({"service": service, "output": str(output), "wxs": str(output / "installer.wxs"),
                      "debroot": str(debroot)}), flush=True)


if __name__ == "__main__":
    for selected, module in [("threats", "threats"), ("audit", "audit_logs"), ("reports", "reports")]:
        prepare(selected, module)
