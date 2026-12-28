"""Deny-by-default RBAC/ABAC Policy Engine for pre-retrieval security trimming."""

from __future__ import annotations

from collections.abc import Iterable
from typing import TypeVar

from veritas_kg.domain.models import (
    AccessDecision,
    AccessPolicy,
    Chunk,
    ClearanceLevel,
    Document,
    UserContext,
)

T = TypeVar("T", Document, Chunk)


def _norm(value: str) -> str:
    return value.strip().lower()


def _norm_set(values: Iterable[str]) -> frozenset[str]:
    return frozenset(_norm(v) for v in values if v and v.strip())


def build_user_context(
    *,
    user_id: str,
    tenant_id: str,
    roles: Iterable[str],
    department: str,
    clearance: ClearanceLevel | str,
    preferred_language: str = "en",
) -> UserContext:
    """Factory normalizing role, department, and clearance inputs into a UserContext."""
    resolved_clearance = (
        clearance if isinstance(clearance, ClearanceLevel) else ClearanceLevel.from_str(clearance)
    )
    return UserContext(
        user_id=user_id.strip(),
        tenant_id=_norm(tenant_id),
        roles=_norm_set(roles),
        department=_norm(department),
        clearance=resolved_clearance,
        preferred_language=_norm(preferred_language),
    )


class RBACPolicyEngine:
    """Evaluates document and chunk access policies prior to retrieval or graph traversal.

    Security invariants:
    1. Deny-by-default: any rule failure denies access.
    2. Strict tenant isolation: cross-tenant access is always denied.
    3. Explicit deny precedence: `denied_roles` overrides all department/role grants.
    4. Clearance monotonicity: user clearance must be >= resource clearance.
    5. Fail-closed on sensitive unscoped resources: CONFIDENTIAL and RESTRICTED
       resources MUST declare at least one allowed department or allowed role.
    """

    def evaluate(
        self,
        user: UserContext,
        policy: AccessPolicy,
        *,
        resource_id: str,
    ) -> AccessDecision:
        """Evaluate whether `user` is authorized under `policy`."""
        user_tenant = _norm(user.tenant_id)
        policy_tenant = _norm(policy.tenant_id)
        if user_tenant != policy_tenant:
            return AccessDecision(
                allowed=False,
                reason=f"tenant_mismatch: user='{user_tenant}' != resource='{policy_tenant}'",
                resource_id=resource_id,
                user_id=user.user_id,
            )

        user_roles = _norm_set(user.roles)
        denied_roles = _norm_set(policy.denied_roles)
        matched_denied = sorted(user_roles & denied_roles)
        if matched_denied:
            return AccessDecision(
                allowed=False,
                reason=f"explicit_role_deny: denied_roles={matched_denied}",
                resource_id=resource_id,
                user_id=user.user_id,
            )

        if user.clearance < policy.clearance:
            return AccessDecision(
                allowed=False,
                reason=(
                    f"insufficient_clearance: user={user.clearance.name} < "
                    f"required={policy.clearance.name}"
                ),
                resource_id=resource_id,
                user_id=user.user_id,
            )

        allowed_depts = _norm_set(policy.allowed_departments)
        allowed_roles = _norm_set(policy.allowed_roles)

        if not allowed_depts and not allowed_roles:
            if policy.clearance >= ClearanceLevel.CONFIDENTIAL:
                return AccessDecision(
                    allowed=False,
                    reason="fail_closed_unscoped_sensitive_resource",
                    resource_id=resource_id,
                    user_id=user.user_id,
                )
            return AccessDecision(
                allowed=True,
                reason=f"allowed_by_clearance:{policy.clearance.name}",
                resource_id=resource_id,
                user_id=user.user_id,
            )

        user_dept = _norm(user.department)
        dept_match = bool(allowed_depts and user_dept in allowed_depts)
        role_match = bool(allowed_roles and (user_roles & allowed_roles))

        if dept_match or role_match:
            matched_via = []
            if dept_match:
                matched_via.append(f"department:{user_dept}")
            if role_match:
                matched_via.append(f"roles:{sorted(user_roles & allowed_roles)}")
            return AccessDecision(
                allowed=True,
                reason=f"allowed_by_scope({','.join(matched_via)})",
                resource_id=resource_id,
                user_id=user.user_id,
            )

        return AccessDecision(
            allowed=False,
            reason=(
                f"scope_denied: user_dept='{user_dept}' not in {sorted(allowed_depts)} "
                f"and roles={sorted(user_roles)} not in {sorted(allowed_roles)}"
            ),
            resource_id=resource_id,
            user_id=user.user_id,
        )

    def can_access_document(self, user: UserContext, document: Document) -> AccessDecision:
        return self.evaluate(user, document.access_policy, resource_id=document.doc_id)

    def can_access_chunk(self, user: UserContext, chunk: Chunk) -> AccessDecision:
        return self.evaluate(user, chunk.access_policy, resource_id=chunk.chunk_id)

    def filter_documents(self, user: UserContext, documents: Iterable[Document]) -> list[Document]:
        return [doc for doc in documents if self.can_access_document(user, doc).allowed]

    def filter_chunks(self, user: UserContext, chunks: Iterable[Chunk]) -> list[Chunk]:
        return [chunk for chunk in chunks if self.can_access_chunk(user, chunk).allowed]
