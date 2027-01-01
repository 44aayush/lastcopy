"""Which accounts can administer others through AWS Organizations."""

from __future__ import annotations

from lastcopy.iam import Access
from lastcopy.model import Account, Snapshot

STACKSETS = "member.org.stacksets.cloudformation.amazonaws.com"
IDENTITY_CENTER = "sso.amazonaws.com"

# AWS documentation uses both names for StackSets trusted access.
_TRUSTED_NAMES = {STACKSETS: {STACKSETS, "stacksets.cloudformation.amazonaws.com"}}


class OrgMap:
    """Answers questions about organisation-wide power. Unknown facts give MAYBE."""

    def __init__(self, snapshot: Snapshot) -> None:
        self.accounts: dict[str, Account] = {a.account_id: a for a in snapshot.accounts}
        self._management_ids = {
            a.management_account_id for a in snapshot.accounts if a.management_account_id
        }

    def is_management(self, account_id: str) -> bool:
        return account_id in self._management_ids

    def _linked(self, a: str, b: str) -> Access:
        """Whether two accounts share an organisation."""
        if a == b:
            return Access.YES
        orgs: list[str | None] = []
        for account_id in (a, b):
            acct = self.accounts[account_id]
            if self.is_management(account_id):
                orgs.append(account_id)
            elif acct.org_member is False:
                return Access.NO
            else:
                orgs.append(acct.management_account_id)
        if None in orgs:
            return Access.MAYBE
        return Access.YES if orgs[0] == orgs[1] else Access.NO

    def _delegated(self, account_id: str, service: str) -> Access:
        """Whether an account is a delegated administrator for a service."""
        acct = self.accounts[account_id]
        if acct.org_member is False:
            return Access.NO
        # Files collected at different times can disagree, so any claim of power counts.
        claims: list[bool] = []
        if acct.delegated_admin_for is not None:
            claims.append(service in acct.delegated_admin_for)
        for other_id, other in self.accounts.items():
            services = other.org_services
            if services is None or services.delegated_admins is None:
                continue
            listed = service in services.delegated_admins.get(account_id, ())
            # Being listed proves membership; being absent only counts within one organisation.
            if listed or self._linked(account_id, other_id) == Access.YES:
                claims.append(listed)
        if not claims:
            return Access.MAYBE
        return Access.YES if any(claims) else Access.NO

    def administers(self, account_id: str, service: str, target_id: str) -> Access:
        """Whether an account can use an organisation-wide service on a target account."""
        linked = self._linked(account_id, target_id)
        delegated = min(linked, self._delegated(account_id, service))
        return max(delegated, self.manages(account_id, target_id))

    def manages(self, account_id: str, target_id: str) -> Access:
        """Whether an account is the management account of a target's organisation."""
        linked = self._linked(account_id, target_id)
        if linked == Access.NO or self.is_management(account_id):
            return linked
        acct = self.accounts[account_id]
        unknown = (
            account_id != target_id
            and acct.org_member is None
            and acct.management_account_id is None
            and self.accounts[target_id].management_account_id is None
        )
        return Access.MAYBE if unknown else Access.NO

    def service_enabled(self, account_id: str, service: str) -> bool | None:
        """Whether the organisation has turned a service on. None if unknown."""
        # A service can only have a delegated administrator once it is on.
        if self._delegated(account_id, service) == Access.YES:
            return True
        names = _TRUSTED_NAMES.get(service, {service})
        claims = [
            not names.isdisjoint(other.org_services.trusted)
            for other_id, other in self.accounts.items()
            if other.org_services is not None
            and other.org_services.trusted is not None
            and self._linked(account_id, other_id) == Access.YES
        ]
        return any(claims) if claims else None

    def missing_administrators(self, account_id: str) -> list[str]:
        """Descriptions of accounts with power over this one that are not in the snapshot."""
        acct = self.accounts[account_id]
        if acct.org_member is None and not self.is_management(account_id):
            return ["any administrators of its organisation (membership unknown)"]
        if acct.org_member is not True:
            return []
        missing: list[str] = []
        admins_known = False
        management = acct.management_account_id
        if management is None:
            missing.append("the management account (unknown)")
        elif management not in self.accounts:
            missing.append(f"management account {management}")
        for other_id, other in self.accounts.items():
            services = other.org_services
            if (
                services is None
                or services.delegated_admins is None
                or self._linked(account_id, other_id) != Access.YES
            ):
                continue
            admins_known = True
            for admin_id, names in sorted(services.delegated_admins.items()):
                entry = f"delegated administrator {admin_id}"
                if (
                    admin_id not in self.accounts
                    and entry not in missing
                    and (STACKSETS in names or IDENTITY_CENTER in names)
                ):
                    missing.append(entry)
        if not admins_known:
            missing.append("any delegated administrators (not known)")
        return missing
