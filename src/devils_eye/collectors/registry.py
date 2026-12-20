"""Collector registry — the single place where the pipeline learns which data
sources exist. Order matters: earlier collectors populate ``ctx.shared`` for
later ones (processes → modules → services → drivers → overlays → signatures →
memory …)."""

from __future__ import annotations

from typing import List

from .adb_emulator import AdbEmulatorCollector
from .artifacts import ArtifactCollector
from .base import Collector
from .deep_forensics import DeepForensicsCollector
from .defender import DefenderCollector
from .drivers import DriverCollector
from .etw import EtwCollector
from .eventlog import EventLogCollector
from .forensics import ForensicTimelineCollector
from .handles import HandleAndUsnCollector
from .kernel_boot import KernelBootCollector
from .memory import MemoryCollector
from .modules import ModuleCollector
from .network import NetworkCollector
from .overlays import OverlayCollector
from .persistence import RegistryPersistenceCollector
from .processes import ProcessCollector
from .scheduled_tasks import ScheduledTaskCollector
from .services import ServiceCollector
from .signatures import SignatureCollector
from .sysmon import SysmonCollector
from .wmi_persist import WmiSubscriptionCollector


def all_collectors() -> List[Collector]:
    return [
        ProcessCollector(),
        ModuleCollector(),
        ServiceCollector(),
        DriverCollector(),
        KernelBootCollector(),
        HandleAndUsnCollector(),
        OverlayCollector(),
        SignatureCollector(),
        MemoryCollector(),
        RegistryPersistenceCollector(),
        ScheduledTaskCollector(),
        WmiSubscriptionCollector(),
        NetworkCollector(),
        DefenderCollector(),
        SysmonCollector(),
        EventLogCollector(),
        EtwCollector(),
        ArtifactCollector(),
        ForensicTimelineCollector(),
        DeepForensicsCollector(),
        AdbEmulatorCollector(),
    ]
