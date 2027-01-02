"""Strict single-source-of-truth whitelist for Tier 3 Automated Remediation Playbooks."""

from typing import Dict, List


REMEDIATION_PLAYBOOKS: Dict[str, Dict[str, str]] = {
    "restart_print_spooler": {
        "label": "Restart Print Spooler",
        "description": "Restarts the Windows Print Spooler service (Spooler) and clears stuck jobs only if specified.",
        "risk": "low",
    },
    "flush_dns": {
        "label": "Flush DNS Cache",
        "description": "Clears the local Windows DNS resolver cache (ipconfig /flushdns).",
        "risk": "low",
    },
    "renew_ip": {
        "label": "Renew DHCP Lease",
        "description": "Releases and renews the IPv4 DHCP lease (ipconfig /release && ipconfig /renew).",
        "risk": "medium",
    },
    "clear_temp_cache": {
        "label": "Clear User/System Temp Cache",
        "description": "Safely removes non-locked temporary files from %TEMP% older than 1 day.",
        "risk": "low",
    },
    "restart_windows_update": {
        "label": "Restart Windows Update Service",
        "description": "Restarts the Windows Update (wuauserv) and Background Intelligent Transfer (bits) services.",
        "risk": "low",
    },
    "clear_browser_cache": {
        "label": "Clear Edge/Chrome Cache",
        "description": "Safely deletes non-locked cache files in the current user's Edge/Chrome cache directories without touching bookmarks, passwords, or history.",
        "risk": "low",
    },
    "disable_copilot": {
        "label": "Disable Windows Copilot",
        "description": "Disables Windows Copilot via policy (TurnOffWindowsCopilot=1) and hides the taskbar Copilot button without touching user files.",
        "risk": "medium",
    },
    "clean_windows_update_cache": {
        "label": "Clean Old Windows Update Cache",
        "description": "Stops wuauserv and bits, safely deletes downloaded update cache files under C:\\Windows\\SoftwareDistribution\\Download, and restarts both services.",
        "risk": "medium",
    },
    "optimize_windows_bloat": {
        "label": "Optimize PC (Disable Bloat & Background Hogs)",
        "description": "Safely disables Copilot, Widgets/News, Bing Start search, Cortana, Xbox Game Bar capture, Windows tips/consumer promos, and background apps via policy — without deleting user files or hospital software.",
        "risk": "medium",
    },
}


def list_playbooks() -> List[Dict[str, str]]:
    """Return all whitelisted remediation playbooks with their key included."""
    return [{"key": key, **meta} for key, meta in REMEDIATION_PLAYBOOKS.items()]
