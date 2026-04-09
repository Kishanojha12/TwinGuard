"""
TwinGuard Wi-Fi Scanner Engine
==============================
Module 1: Captures 802.11 Beacon and Probe Response frames
using Scapy in monitor mode (Linux) or simulated data (demo mode).
"""

from __future__ import annotations

import asyncio
import logging
import platform
import random
import time
from datetime import datetime
from typing import AsyncGenerator, Optional

from app.models import CipherSuite, ScannedNetwork

logger = logging.getLogger("twinguard")


# ---------------------------------------------------------------------------
# Demo / Simulation Mode
# ---------------------------------------------------------------------------

# Realistic sample networks for demo mode
DEMO_NETWORKS = [
    {
        "ssid": "HomeWiFi-5G",
        "bssid": "AA:BB:CC:DD:EE:01",
        "rssi": -45.0,
        "channel": 36,
        "cipher": CipherSuite.WPA2,
        "beacon_interval": 100,
    },
    {
        "ssid": "CoffeeShop_Free",
        "bssid": "11:22:33:44:55:01",
        "rssi": -62.0,
        "channel": 6,
        "cipher": CipherSuite.WPA2,
        "beacon_interval": 100,
    },
    {
        "ssid": "OfficeNet",
        "bssid": "DE:AD:BE:EF:00:01",
        "rssi": -50.0,
        "channel": 11,
        "cipher": CipherSuite.WPA3,
        "beacon_interval": 100,
    },
    {
        "ssid": "Airport_WiFi",
        "bssid": "FE:DC:BA:98:76:01",
        "rssi": -70.0,
        "channel": 1,
        "cipher": CipherSuite.WPA2,
        "beacon_interval": 100,
    },
    {
        "ssid": "Library_Public",
        "bssid": "AB:CD:EF:12:34:01",
        "rssi": -55.0,
        "channel": 44,
        "cipher": CipherSuite.WPA2,
        "beacon_interval": 100,
    },
]

# Evil Twin variants — same SSID but different BSSID, sometimes weaker crypto
EVIL_TWIN_VARIANTS = [
    {
        "ssid": "CoffeeShop_Free",
        "bssid": "66:77:88:99:AA:BB",
        "rssi": -35.0,        # Suspiciously strong signal
        "channel": 1,          # Different channel
        "cipher": CipherSuite.OPEN,  # Downgraded encryption!
        "beacon_interval": 100,
    },
    {
        "ssid": "HomeWiFi-5G",
        "bssid": "CC:DD:EE:FF:00:11",
        "rssi": -40.0,
        "channel": 40,         # Different channel
        "cipher": CipherSuite.WPA2,
        "beacon_interval": 100,
    },
    {
        "ssid": "OfficeNet",
        "bssid": "BA:DC:0F:FE:E0:01",
        "rssi": -30.0,         # Very strong (Evil Twin amplified)
        "channel": 6,          # Different channel
        "cipher": CipherSuite.WPA,   # Downgraded from WPA3
        "beacon_interval": 100,
    },
]


class DemoScanner:
    """
    Simulated Wi-Fi scanner for testing and development.
    Generates realistic beacon data with occasional Evil Twin injections.
    """

    def __init__(self, evil_twin_probability: float = 0.3):
        """
        Args:
            evil_twin_probability: Chance (0.0-1.0) of injecting an evil twin per scan
        """
        self.evil_twin_probability = evil_twin_probability
        self._scan_count = 0

    def scan(self) -> list[ScannedNetwork]:
        """
        Perform a simulated scan returning a list of detected networks.

        Returns:
            List of ScannedNetwork objects with realistic RSSI jitter
        """
        self._scan_count += 1
        networks = []

        # Always include the base legitimate networks with RSSI jitter
        for net in DEMO_NETWORKS:
            rssi_jitter = random.gauss(0, 3)  # ±3 dBm random variation
            networks.append(ScannedNetwork(
                ssid=net["ssid"],
                bssid=net["bssid"],
                rssi=net["rssi"] + rssi_jitter,
                channel=net["channel"],
                cipher=net["cipher"],
                beacon_interval=net["beacon_interval"],
                timestamp=datetime.utcnow(),
            ))

        # Probabilistically inject evil twin(s)
        if random.random() < self.evil_twin_probability:
            twin = random.choice(EVIL_TWIN_VARIANTS)
            rssi_jitter = random.gauss(0, 2)
            networks.append(ScannedNetwork(
                ssid=twin["ssid"],
                bssid=twin["bssid"],
                rssi=twin["rssi"] + rssi_jitter,
                channel=twin["channel"],
                cipher=twin["cipher"],
                beacon_interval=twin["beacon_interval"],
                timestamp=datetime.utcnow(),
            ))
            logger.debug(
                f"[DEMO] Evil twin injected: {twin['ssid']} @ {twin['bssid']}"
            )

        logger.info(f"[DEMO] Scan #{self._scan_count}: {len(networks)} networks found")
        return networks


# ---------------------------------------------------------------------------
# Real Scapy Scanner (Linux with monitor mode)
# ---------------------------------------------------------------------------

class ScapyScanner:
    """
    Real Wi-Fi scanner using Scapy to capture 802.11 Beacon and
    Probe Response frames. Requires Linux with a wireless adapter
    in monitor mode.
    """

    def __init__(self, interface: str = "wlan0mon", scan_duration: float = 3.0):
        """
        Args:
            interface: Monitor-mode wireless interface name
            scan_duration: Duration in seconds to capture frames per scan
        """
        self.interface = interface
        self.scan_duration = scan_duration

    def scan(self) -> list[ScannedNetwork]:
        """
        Capture 802.11 Beacon/Probe Response frames and extract network info.

        Returns:
            List of ScannedNetwork objects
        """
        try:
            from scapy.all import Dot11, Dot11Beacon, Dot11Elt, Dot11ProbeResp, RadioTap, sniff
        except ImportError:
            logger.error("Scapy not available. Install with: pip install scapy")
            return []

        networks: dict[str, ScannedNetwork] = {}

        def packet_handler(pkt):
            """Process each captured packet."""
            if not pkt.haslayer(Dot11Beacon) and not pkt.haslayer(Dot11ProbeResp):
                return

            # Extract basic info from the Dot11 layer
            bssid = pkt[Dot11].addr2
            if not bssid:
                return

            # Extract SSID from Dot11Elt (Information Element)
            ssid = ""
            stats = pkt[Dot11Beacon].network_stats() if pkt.haslayer(Dot11Beacon) else {}

            elt = pkt.getlayer(Dot11Elt)
            while elt:
                if elt.ID == 0:  # SSID parameter set
                    try:
                        ssid = elt.info.decode("utf-8", errors="ignore")
                    except Exception:
                        ssid = ""
                    break
                elt = elt.payload.getlayer(Dot11Elt)

            if not ssid:
                return

            # Extract RSSI from RadioTap header
            rssi = -100.0
            if pkt.haslayer(RadioTap):
                rssi = float(getattr(pkt[RadioTap], "dBm_AntSignal", -100))

            # Extract channel
            channel = self._extract_channel(pkt)

            # Determine cipher suite
            cipher = self._determine_cipher(pkt, stats)

            # Extract beacon interval
            beacon_interval = 100
            if pkt.haslayer(Dot11Beacon):
                beacon_interval = pkt[Dot11Beacon].beacon_interval

            # Deduplicate by BSSID (keep strongest signal)
            key = f"{ssid}_{bssid}"
            if key not in networks or networks[key].rssi < rssi:
                networks[key] = ScannedNetwork(
                    ssid=ssid,
                    bssid=bssid.upper(),
                    rssi=rssi,
                    channel=channel,
                    cipher=cipher,
                    beacon_interval=beacon_interval,
                    timestamp=datetime.utcnow(),
                )

        try:
            logger.info(f"Scanning on {self.interface} for {self.scan_duration}s...")
            sniff(
                iface=self.interface,
                prn=packet_handler,
                timeout=self.scan_duration,
                store=False,
            )
        except Exception as e:
            logger.error(f"Scapy scan failed: {e}")
            return []

        logger.info(f"Scan complete: {len(networks)} networks found")
        return list(networks.values())

    def _extract_channel(self, pkt) -> int:
        """Extract the operating channel from the packet."""
        try:
            from scapy.all import Dot11Elt
            elt = pkt.getlayer(Dot11Elt)
            while elt:
                if elt.ID == 3:  # DS Parameter Set
                    return int(elt.info[0])
                elt = elt.payload.getlayer(Dot11Elt)
        except Exception:
            pass

        # Try from RadioTap frequency
        try:
            from scapy.all import RadioTap
            if pkt.haslayer(RadioTap):
                freq = pkt[RadioTap].ChannelFrequency
                if 2412 <= freq <= 2484:
                    return (freq - 2407) // 5
                elif 5180 <= freq <= 5825:
                    return (freq - 5000) // 5
        except Exception:
            pass

        return 0

    def _determine_cipher(self, pkt, stats: dict) -> CipherSuite:
        """Determine the cipher suite from the beacon frame."""
        try:
            crypto = stats.get("crypto", set())
            if not crypto:
                return CipherSuite.OPEN

            crypto_str = " ".join(str(c) for c in crypto).upper()

            if "WPA3" in crypto_str or "SAE" in crypto_str:
                return CipherSuite.WPA3
            elif "WPA2" in crypto_str or "RSN" in crypto_str:
                return CipherSuite.WPA2
            elif "WPA" in crypto_str:
                return CipherSuite.WPA
            elif "WEP" in crypto_str:
                return CipherSuite.WEP
            else:
                return CipherSuite.OPEN
        except Exception:
            return CipherSuite.UNKNOWN


# ---------------------------------------------------------------------------
# Scanner Factory & Async Wrapper
# ---------------------------------------------------------------------------

def create_scanner(
    demo_mode: bool = True,
    interface: str = "wlan0mon",
    scan_duration: float = 3.0,
    evil_twin_probability: float = 0.3,
):
    """
    Factory function to create the appropriate scanner.

    Args:
        demo_mode: Use simulated data
        interface: Monitor-mode interface name (Linux only)
        scan_duration: Time to capture per scan (real mode only)
        evil_twin_probability: Evil twin injection chance (demo mode only)

    Returns:
        Scanner instance (DemoScanner or ScapyScanner)
    """
    if demo_mode or platform.system() != "Linux":
        if not demo_mode and platform.system() != "Linux":
            logger.warning(
                f"Real scanner not available on {platform.system()}. "
                "Falling back to demo mode."
            )
        return DemoScanner(evil_twin_probability=evil_twin_probability)
    else:
        return ScapyScanner(interface=interface, scan_duration=scan_duration)


async def scan_loop(
    scanner,
    interval: float = 5.0,
) -> AsyncGenerator[list[ScannedNetwork], None]:
    """
    Async generator that yields scan results at regular intervals.

    Args:
        scanner: Scanner instance
        interval: Seconds between scans

    Yields:
        List of ScannedNetwork objects per scan cycle
    """
    while True:
        try:
            # Run the synchronous scan in a thread pool
            loop = asyncio.get_event_loop()
            networks = await loop.run_in_executor(None, scanner.scan)
            yield networks
        except Exception as e:
            logger.error(f"Scan error: {e}")
            yield []

        await asyncio.sleep(interval)
