"""Recommendation Engine: ranks the thirteen supported tests from observations and triage.

Observations come from the preliminary test; triage is the existing passive review of the
captured request. Neither confirms anything: a recommendation says which specialised test
is worth running and why (docs/workflow-redesign.md, section 7).
"""

from app.domain.models.bug_boundary import TriageResponse
from app.domain.models.preliminary import BehaviorObservation, TestRecommendation

FAMILY_ORDER = (
    "xss",
    "sql_injection",
    "nosql_injection",
    "os_command_injection",
    "ssti",
    "xxe",
    "authentication_logic",
    "jwt_oauth",
    "mfa",
    "password_reset",
    "authorization_logic",
    "context_access_control",
    "vertical_access_control",
)
DOMAIN = {
    "xss": "injection",
    "sql_injection": "injection",
    "nosql_injection": "injection",
    "os_command_injection": "injection",
    "ssti": "injection",
    "xxe": "injection",
    "authentication_logic": "authentication",
    "jwt_oauth": "authentication",
    "mfa": "authentication",
    "password_reset": "authentication",
    "authorization_logic": "authorization",
    "context_access_control": "authorization",
    "vertical_access_control": "authorization",
}
LABEL = {
    "xss": "XSS",
    "sql_injection": "SQL Injection",
    "nosql_injection": "NoSQL Injection",
    "os_command_injection": "OS Command Injection",
    "ssti": "SSTI",
    "xxe": "XXE",
    "authentication_logic": "Authentication Logic",
    "jwt_oauth": "JWT & OAuth",
    "mfa": "MFA / 2FA",
    "password_reset": "Password Reset",
    "authorization_logic": "Horizontal IDOR",
    "context_access_control": "Context-Dependent Access Control",
    "vertical_access_control": "Vertical Access Control",
}
# The preliminary profile whose probes can produce evidence for an injection family.
PROBED_BY = {
    "xss": "special_characters",
    "sql_injection": "special_characters",
    "nosql_injection": "special_characters",
    "ssti": "special_characters",
}
VERIFICATION = {
    "xss": "A headless browser must record script execution on the attack page and not on the baseline page.",
    "sql_injection": "The error must follow quote parity, or a TRUE/FALSE condition pair must switch the response.",
    "nosql_injection": "A TRUE/FALSE JavaScript condition pair must switch the response.",
    "os_command_injection": "A marker command must produce its output, or a timing pair must differ as predicted.",
    "ssti": "An arithmetic expression must be evaluated on the attack page and not on the baseline page.",
    "xxe": "An external entity must trigger the expected loopback callback.",
    "authentication_logic": "The replayed scenario must reach an authenticated state it should not reach.",
    "jwt_oauth": "A modified token or OAuth parameter must be accepted by the server.",
    "mfa": "The protected step must be reachable without completing the second factor.",
    "password_reset": "The reset must complete for an account without its valid token.",
    "authorization_logic": "Another account's object must be returned to the attacker session.",
    "context_access_control": "The gated action must succeed with the context check bypassed.",
    "vertical_access_control": "A privileged function must respond to a low-privilege session.",
}
REQUIRED_CONTEXT = {
    "authentication_logic": [
        "A login or session-handling request (credentials or a session cookie).",
        "The response that shows whether the login succeeded.",
    ],
    "jwt_oauth": [
        "A request that carries a JWT or OAuth parameters (redirect_uri, state, code).",
    ],
    "mfa": [
        "The login step and the second-factor step, sent as a sequence.",
    ],
    "password_reset": [
        "The reset-request transaction and the reset-confirm transaction.",
    ],
    "authorization_logic": [
        "A request that names an object (id, order, document).",
        "A second account that must not be able to read that object.",
    ],
    "context_access_control": [
        "The workflow steps, or the context headers and flags, that gate the action.",
    ],
    "vertical_access_control": [
        "The same request captured with a low-privilege and a high-privilege session.",
    ],
}
PRIORITY_RANK = {
    "recommended": 0,
    "low_priority": 1,
    "insufficient_evidence": 2,
    "context_required": 3,
    "unsupported": 4,
}
STRENGTH_RANK = {"strong": 0, "moderate": 1, "weak": 2}
CONFIDENCE_RANK = {"high": 0, "medium": 1, "low": 2}


class RecommendationEngine:
    def recommend(
        self,
        observations: list[BehaviorObservation],
        triage: TriageResponse | None,
        *,
        profiles_run: set[str],
        inputs_probed: int,
        xml_body: bool,
    ) -> list[TestRecommendation]:
        catalog = (
            {item.family: item.support_status for item in triage.family_catalog}
            if triage is not None
            else {}
        )
        ranked: list[tuple[int, int, int, TestRecommendation]] = []
        for order, family in enumerate(FAMILY_ORDER):
            available = catalog.get(family, "supported_now") == "supported_now"
            supporting = sorted(
                (obs for obs in observations if family in obs.possible_families),
                key=lambda obs: STRENGTH_RANK[obs.strength],
            )
            hint = self._triage_hint(triage, family)
            # Once an input has been probed for this family, what the probes showed
            # outranks the passive guess made from the captured request alone.
            probed = bool(inputs_probed) and PROBED_BY.get(family) in profiles_run
            strength = STRENGTH_RANK[supporting[0].strength] if supporting else 3
            if not available:
                priority = "unsupported"
                reason = f"This backend has no analyzer ready for {LABEL[family]}."
                supporting = []
            elif supporting and supporting[0].strength in {"strong", "moderate"}:
                priority = "recommended"
                reason = supporting[0].summary
            elif not probed and hint is not None and hint[0] in {"high", "medium"}:
                priority = "recommended"
                reason = f"Passive triage of the captured request: {hint[1]}"
            elif supporting:
                priority = "low_priority"
                reason = supporting[0].summary
            elif not probed and hint is not None:
                priority = "low_priority"
                reason = f"Passive triage of the captured request: {hint[1]}"
            else:
                priority, reason = self._without_signal(
                    family, profiles_run, inputs_probed, xml_body
                )
                if probed and hint is not None:
                    reason += f" Passive triage had noted: {hint[1]}"
            ranked.append(
                (
                    PRIORITY_RANK[priority],
                    strength,
                    order,
                    TestRecommendation(
                        family=family,
                        domain=DOMAIN[family],
                        priority=priority,
                        reason=reason,
                        supporting_observations=[o.observation_id for o in supporting],
                        required_context=(
                            REQUIRED_CONTEXT.get(family, [])
                            if priority == "context_required"
                            else []
                        ),
                        analyzer_available=available,
                        verification_requirement=VERIFICATION[family],
                    ),
                )
            )
        ranked.sort(key=lambda item: item[:3])
        return [item[3] for item in ranked]

    @staticmethod
    def _triage_hint(
        triage: TriageResponse | None, family: str
    ) -> tuple[str, str] | None:
        """Strongest passive hint for the family as (confidence, reason)."""
        if triage is None:
            return None
        boundary = triage.bug_boundary
        hints = [
            (hint.confidence, hint.reason)
            for hint in boundary.review_hints
            if hint.family == family
        ]
        if family == "xss" and boundary.actions.run_xss_analysis.state == "enabled":
            hints.append(("medium", boundary.actions.run_xss_analysis.reason))
        if boundary.suggested_family == family and not any(
            confidence in {"high", "medium"} for confidence, _ in hints
        ):
            hints.append(("medium", "the Security Test Planner suggests this test."))
        if not hints:
            return None
        return min(hints, key=lambda hint: CONFIDENCE_RANK[hint[0]])

    @staticmethod
    def _without_signal(
        family: str, profiles_run: set[str], inputs_probed: int, xml_body: bool
    ) -> tuple[str, str]:
        if DOMAIN[family] != "injection":
            return (
                "context_required",
                f"{LABEL[family]} depends on session, role or workflow context that "
                "fuzzing one request cannot show.",
            )
        if family == "xxe":
            if not xml_body:
                return "unsupported", "The request has no XML body to carry an entity."
            return (
                "insufficient_evidence",
                "The request has an XML body, but nothing observed so far points to "
                "entity processing.",
            )
        if family == "os_command_injection":
            return (
                "insufficient_evidence",
                "Character fuzzing gives no safe generic signal for command injection; "
                "run its own active test when the input may reach a system command.",
            )
        if inputs_probed and PROBED_BY[family] in profiles_run:
            plural = "input was" if inputs_probed == 1 else "inputs were"
            return (
                "insufficient_evidence",
                f"{inputs_probed} {plural} probed with the character-handling profile "
                f"and showed no sign of {LABEL[family]}.",
            )
        return (
            "insufficient_evidence",
            "No input was probed with the character-handling profile, so there is "
            f"no observation for {LABEL[family]}.",
        )
