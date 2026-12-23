# AD GPO Deployment — NetTrack Live Remote Agent

Deploy `NetTrack_Remote_Agent.ps1` across all domain PCs automatically using Active Directory Group Policy (GPO).

## 1. Stage the Script in `NETLOGON`
Run on the Domain Controller (or a PC with write access to `NETLOGON`):

```powershell
irm 'http://192.168.10.58:8008/settings/remote-agent-script?host=192.168.10.58' `
  -OutFile '\\DHEBHLOCAL\NETLOGON\NetTrack_Remote_Agent.ps1'
```

## 2. Create and Link the GPO
1. Open **Group Policy Management (`gpmc.msc`)**.
2. Create a GPO named **`NetTrack Live Remote Agent`** and link it to your domain or staff OU.
3. Edit the GPO → **User Configuration → Policies → Windows Settings → Scripts (Logon/Logoff) → Logon**.
4. Open the **PowerShell Scripts** tab → **Add...**:
   - **Script Name:** `\\DHEBHLOCAL\NETLOGON\NetTrack_Remote_Agent.ps1`
   - **Script Parameters:** `-Install`
5. Click **OK** → **Apply** → **OK**.

## 3. Verify
Run `gpupdate /force` on a test PC, sign out and back in, and confirm the PC appears live under `http://192.168.10.58:8008/devices`.

## Elevated System Playbooks (Optional per PC)
Live screen capture (`CopyFromScreen`) must run in the logged-in user's desktop session.
On PCs where you also want admin-level remediation playbooks (`flush_dns`, `renew_ip`, `restart_print_spooler`, `restart_windows_update`), run from **PowerShell (Run as Administrator)**:

```powershell
$p = Join-Path $env:TEMP 'NetTrack_Remote_Agent.ps1'
irm 'http://192.168.10.58:8008/settings/remote-agent-script?host=192.168.10.58' -OutFile $p
& $p -Install -Elevated
```

## Immediate Bulk Push (Online PCs)
To push immediately to online Windows PCs without waiting for logon:

```powershell
D:\ITSM-mysql\.venv\Scripts\python.exe D:\ITSM-mysql\scripts\push_agent_all_pcs.py --dry-run
D:\ITSM-mysql\.venv\Scripts\python.exe D:\ITSM-mysql\scripts\push_agent_all_pcs.py --workers 4
```
