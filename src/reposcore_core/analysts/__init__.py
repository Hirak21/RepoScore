"""The five specialised analyst modules."""

from .base import AuditContext, BaseAnalyst, FactorDraft
from .code_quality import CodeQualityAnalyst
from .docs_devops import DocsDevOpsAnalyst
from .functionality import FunctionalityAnalyst
from .security import SecurityAnalyst
from .testing import TestingAnalyst

ANALYSTS: tuple[type[BaseAnalyst], ...] = (
    SecurityAnalyst,
    CodeQualityAnalyst,
    FunctionalityAnalyst,
    TestingAnalyst,
    DocsDevOpsAnalyst,
)

__all__ = [
    "ANALYSTS",
    "AuditContext",
    "BaseAnalyst",
    "CodeQualityAnalyst",
    "DocsDevOpsAnalyst",
    "FactorDraft",
    "FunctionalityAnalyst",
    "SecurityAnalyst",
    "TestingAnalyst",
]
