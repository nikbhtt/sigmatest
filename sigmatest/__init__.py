"""sigmatest: unit-test, lint and replay Sigma-style detection rules."""
__version__ = "0.1.0"

from .modifiers import RuleError  # noqa: E402
from .rule import Rule, load_rules, rule_from_dict  # noqa: E402
from .testing import lint, load_tests, run_tests, scan  # noqa: E402

__all__ = ["Rule", "RuleError", "lint", "load_rules", "load_tests", "rule_from_dict", "run_tests", "scan", "__version__"]
