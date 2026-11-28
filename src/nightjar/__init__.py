"""nightjar — 打更: a night watchman for the home network.

Layers, each in its own process with its own permissions:

    router/nightjar-guard     root on the router; the only thing that can act
    linkwatch / webwatch    read-only observers on the workstation
    repair                  a model with six tools and no seventh
    escalate                a second opinion, and the owner-action contract
    report                  the knock: silent unless something changed
"""

from .config import Config, ConfigError, load  # noqa: F401
from .guard import Guard  # noqa: F401
from .report import OwnerNotifier, evaluate, render  # noqa: F401

__version__ = "0.1.0"
