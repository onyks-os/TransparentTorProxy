# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""Stateless Firewall Package - Isolation via dedicated nftables tables."""

import pwd as pwd
import subprocess as subprocess

from ttp.firewall.builder import (
    _build_ruleset as _build_ruleset,
)
from ttp.firewall.builder import (
    _has_cgroup_bypass_support as _has_cgroup_bypass_support,
)
from ttp.firewall.emergency import (
    apply_active_socket_slaughter as apply_active_socket_slaughter,
)
from ttp.firewall.emergency import (
    apply_emergency_killswitch as apply_emergency_killswitch,
)
from ttp.firewall.emergency import (
    apply_teardown_lockdown as apply_teardown_lockdown,
)
from ttp.firewall.emergency import (
    block_tor_ports as block_tor_ports,
)
from ttp.firewall.emergency import (
    unblock_tor_ports as unblock_tor_ports,
)
from ttp.firewall.redirected import (
    close_redirected_sockets as close_redirected_sockets,
)
from ttp.firewall.runner import (
    RULES_TEMP_PATH as RULES_TEMP_PATH,
)
from ttp.firewall.runner import (
    _run_nft as _run_nft,
)
from ttp.firewall.runner import (
    _run_nft_string as _run_nft_string,
)
from ttp.firewall.runner import (
    apply_rules as apply_rules,
)
from ttp.firewall.runner import (
    destroy_rules as destroy_rules,
)
from ttp.firewall.runner import (
    read_counters as read_counters,
)
from ttp.firewall.runner import (
    read_table_listing as read_table_listing,
)
from ttp.firewall.runner import (
    table_fingerprint as table_fingerprint,
)
from ttp.state import LOCK_DIR as LOCK_DIR

__all__ = [
    "LOCK_DIR",
    "RULES_TEMP_PATH",
    "_build_ruleset",
    "_has_cgroup_bypass_support",
    "_run_nft",
    "_run_nft_string",
    "apply_active_socket_slaughter",
    "apply_emergency_killswitch",
    "apply_rules",
    "apply_teardown_lockdown",
    "block_tor_ports",
    "close_redirected_sockets",
    "destroy_rules",
    "pwd",
    "read_counters",
    "read_table_listing",
    "subprocess",
    "table_fingerprint",
    "unblock_tor_ports",
]
