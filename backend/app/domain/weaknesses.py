"""Stable weakness names shared by single- and multi-transaction analyzers."""

MFA_PRE_SESSION = "Session issued before second factor (verify enforcement)"
VERTICAL_LOW_PRIVILEGE_ACCESS = (
    "Administrative function reachable with low-privileged session"
)
# Two transactions settle what one cannot: the confirmation step the weakness
# tables already ask for (an always-true/always-false pair, or a delay).
VERTICAL_CONTROL_BYPASS_PAIR = (
    "Access control bypass confirmed by a refused control request"
)
INJECTION_CONDITION_ORACLE = "Injection confirmed by conditional responses"
INJECTION_TIME_ORACLE = "Injection confirmed by a time delay"
