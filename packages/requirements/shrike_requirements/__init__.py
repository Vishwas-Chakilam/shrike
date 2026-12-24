"""Requirements, traceability and threat model."""

from shrike.spec import FULL, StepSpec

STEPS: tuple[StepSpec, ...] = (
    StepSpec("threat.model", "threat_modeling", "static", "shrike_requirements.threat_model", "STRIDE threat model", modes=FULL,
             section="security",
             types=frozenset({"threat-model"})),
    StepSpec("brd.extract", "requirements", "static", "shrike_requirements.brd_extract", "Requirements extraction", modes=FULL,
             types=frozenset({"requirements"})),
    StepSpec("brd.trace", "requirements", "verify", "shrike_requirements.brd_trace", "Requirements traceability", modes=FULL,
             types=frozenset({"requirements"})),
)
