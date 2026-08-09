"""
AWS IAM Policy Evaluator

Parses AWS IAM policy documents, evaluates access permissions, and detects
known privilege escalation paths. Creates typed graph edges for IAM relationships.
"""

import json
import re
import logging
from dataclasses import dataclass, field
from enum import Enum

logger = logging.getLogger("optimus.iam_evaluator")


class AccessResult(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    IMPLICIT_DENY = "IMPLICIT_DENY"


@dataclass
class IAMStatement:
    effect: str  # "Allow" or "Deny"
    actions: list[str] = field(default_factory=list)
    resources: list[str] = field(default_factory=list)
    conditions: dict = field(default_factory=dict)
    sid: str = ""


@dataclass
class EscalationPath:
    name: str
    description: str
    required_permissions: list[str]
    severity: str  # "CRITICAL", "HIGH", "MEDIUM"
    attck_tactic_id: str = "T1548"
    attck_tactic_name: str = "Abuse Elevation Control Mechanism"
    attck_tactic_phase: str = "Privilege Escalation"


@dataclass
class IAMNode:
    node_id: str
    node_type: str  # "IAMUser", "IAMRole", "IAMGroup", "IAMPolicy"
    name: str
    arn: str
    properties: dict = field(default_factory=dict)
    statements: list[IAMStatement] = field(default_factory=list)


# ─────────────────────────────────────────────
# Known Privilege Escalation Patterns
# ─────────────────────────────────────────────

PRIVESC_PATTERNS: list[EscalationPath] = [
    EscalationPath(
        name="CreatePolicyVersion",
        description="Can create a new version of an IAM policy and set it as default, granting themselves any permissions.",
        required_permissions=["iam:CreatePolicyVersion"],
        severity="CRITICAL",
    ),
    EscalationPath(
        name="SetDefaultPolicyVersion",
        description="Can set any existing policy version as default to activate dormant over-permissive versions.",
        required_permissions=["iam:SetDefaultPolicyVersion"],
        severity="HIGH",
    ),
    EscalationPath(
        name="AttachUserPolicy",
        description="Can attach any managed policy (including AdministratorAccess) to their own user.",
        required_permissions=["iam:AttachUserPolicy"],
        severity="CRITICAL",
    ),
    EscalationPath(
        name="AttachRolePolicy",
        description="Can attach any managed policy to a role they can assume.",
        required_permissions=["iam:AttachRolePolicy"],
        severity="CRITICAL",
    ),
    EscalationPath(
        name="AttachGroupPolicy",
        description="Can attach any managed policy to a group they belong to.",
        required_permissions=["iam:AttachGroupPolicy"],
        severity="CRITICAL",
    ),
    EscalationPath(
        name="PutUserPolicy",
        description="Can create an inline policy on their own user with arbitrary permissions.",
        required_permissions=["iam:PutUserPolicy"],
        severity="CRITICAL",
    ),
    EscalationPath(
        name="PutRolePolicy",
        description="Can create an inline policy on a role they can assume.",
        required_permissions=["iam:PutRolePolicy"],
        severity="CRITICAL",
    ),
    EscalationPath(
        name="PassRole+Lambda",
        description="Can pass a high-privilege role to a new Lambda function and invoke it.",
        required_permissions=["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"],
        severity="CRITICAL",
    ),
    EscalationPath(
        name="PassRole+EC2",
        description="Can launch an EC2 instance with a high-privilege instance profile.",
        required_permissions=["iam:PassRole", "ec2:RunInstances"],
        severity="CRITICAL",
    ),
    EscalationPath(
        name="PassRole+CloudFormation",
        description="Can create a CloudFormation stack with a high-privilege service role.",
        required_permissions=["iam:PassRole", "cloudformation:CreateStack"],
        severity="HIGH",
    ),
    EscalationPath(
        name="AssumeRole Chain",
        description="Can assume a role with higher privileges than their own.",
        required_permissions=["sts:AssumeRole"],
        severity="HIGH",
    ),
    EscalationPath(
        name="CreateAccessKey",
        description="Can create access keys for other IAM users.",
        required_permissions=["iam:CreateAccessKey"],
        severity="HIGH",
    ),
    EscalationPath(
        name="CreateLoginProfile",
        description="Can create console login credentials for other IAM users.",
        required_permissions=["iam:CreateLoginProfile"],
        severity="HIGH",
    ),
    EscalationPath(
        name="UpdateLoginProfile",
        description="Can change the console password of other IAM users.",
        required_permissions=["iam:UpdateLoginProfile"],
        severity="HIGH",
    ),
    EscalationPath(
        name="PassRole+Glue",
        description="Can create a Glue dev endpoint with a high-privilege role and SSH into it.",
        required_permissions=["iam:PassRole", "glue:CreateDevEndpoint"],
        severity="HIGH",
    ),
    EscalationPath(
        name="UpdateAssumeRolePolicy",
        description="Can modify the trust policy of a role to allow themselves to assume it.",
        required_permissions=["iam:UpdateAssumeRolePolicy"],
        severity="CRITICAL",
    ),
]


class IAMPolicyEvaluator:
    """Evaluates AWS IAM policies for access and privilege escalation."""

    def __init__(self):
        self.policies: dict[str, list[IAMStatement]] = {}  # arn → statements

    def parse_iam_policy(self, policy_json: str) -> list[IAMStatement]:
        """Parses an AWS IAM policy document JSON string."""
        try:
            doc = json.loads(policy_json)
        except json.JSONDecodeError as e:
            raise ValueError(f"Invalid IAM policy JSON: {e}")

        if isinstance(doc, str):
            doc = json.loads(doc)

        statements = []
        raw_statements = doc.get("Statement", [])
        if isinstance(raw_statements, dict):
            raw_statements = [raw_statements]

        for stmt in raw_statements:
            effect = stmt.get("Effect", "Deny")
            actions = stmt.get("Action", [])
            if isinstance(actions, str):
                actions = [actions]
            resources = stmt.get("Resource", ["*"])
            if isinstance(resources, str):
                resources = [resources]
            conditions = stmt.get("Condition", {})
            sid = stmt.get("Sid", "")

            statements.append(IAMStatement(
                effect=effect,
                actions=actions,
                resources=resources,
                conditions=conditions,
                sid=sid,
            ))

        return statements

    def evaluate_access(
        self, statements: list[IAMStatement], resource_arn: str, action: str
    ) -> AccessResult:
        """
        Evaluates whether the given statements allow/deny a specific action on a resource.
        Follows AWS evaluation logic: explicit Deny > explicit Allow > implicit Deny.
        """
        explicit_allow = False

        for stmt in statements:
            if not self._matches_resource(stmt.resources, resource_arn):
                continue
            if not self._matches_action(stmt.actions, action):
                continue

            if stmt.effect == "Deny":
                return AccessResult.DENY
            elif stmt.effect == "Allow":
                explicit_allow = True

        if explicit_allow:
            return AccessResult.ALLOW

        return AccessResult.IMPLICIT_DENY

    def find_privilege_escalation_paths(
        self, statements: list[IAMStatement]
    ) -> list[EscalationPath]:
        """
        Checks a set of IAM statements against known privilege escalation patterns.
        Returns all patterns where the user has sufficient permissions.
        """
        # Collect all allowed actions (on wildcard resource for simplicity)
        allowed_actions: set[str] = set()
        for stmt in statements:
            if stmt.effect == "Allow":
                for action in stmt.actions:
                    allowed_actions.add(action.lower())

        found: list[EscalationPath] = []
        for pattern in PRIVESC_PATTERNS:
            if all(
                self._action_covered(perm.lower(), allowed_actions)
                for perm in pattern.required_permissions
            ):
                found.append(pattern)

        return found

    @staticmethod
    def _matches_resource(resource_patterns: list[str], resource_arn: str) -> bool:
        for pattern in resource_patterns:
            if pattern == "*":
                return True
            # Convert IAM wildcard to regex
            regex = re.escape(pattern).replace(r"\*", ".*").replace(r"\?", ".")
            if re.fullmatch(regex, resource_arn):
                return True
        return False

    @staticmethod
    def _matches_action(action_patterns: list[str], action: str) -> bool:
        action_lower = action.lower()
        for pattern in action_patterns:
            pattern_lower = pattern.lower()
            if pattern_lower == "*":
                return True
            regex = re.escape(pattern_lower).replace(r"\*", ".*").replace(r"\?", ".")
            if re.fullmatch(regex, action_lower):
                return True
        return False

    @staticmethod
    def _action_covered(required: str, allowed: set[str]) -> bool:
        """Check if a required action is covered by any of the allowed actions (with wildcard support)."""
        if required in allowed or "*" in allowed:
            return True
        for allowed_action in allowed:
            regex = re.escape(allowed_action).replace(r"\*", ".*").replace(r"\?", ".")
            if re.fullmatch(regex, required):
                return True
        return False


def parse_aws_config(config_json: str) -> list[IAMNode]:
    """
    Parses an AWS IAM config export (from AWS Config, Access Analyzer, or custom export).
    Expected format:
    {
        "users": [...],
        "roles": [...],
        "groups": [...],
        "policies": [...]
    }
    """
    try:
        data = json.loads(config_json)
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid AWS config JSON: {e}")

    evaluator = IAMPolicyEvaluator()
    nodes: list[IAMNode] = []

    # Parse users
    for user in data.get("users", []):
        arn = user.get("Arn", user.get("arn", ""))
        name = user.get("UserName", user.get("user_name", arn.split("/")[-1] if arn else "unknown"))
        statements = []
        for policy in user.get("AttachedPolicies", user.get("policies", [])):
            policy_doc = policy.get("PolicyDocument", policy.get("document", "{}"))
            if isinstance(policy_doc, str):
                try:
                    stmts = evaluator.parse_iam_policy(policy_doc)
                    statements.extend(stmts)
                except Exception:
                    pass
            elif isinstance(policy_doc, dict):
                try:
                    stmts = evaluator.parse_iam_policy(json.dumps(policy_doc))
                    statements.extend(stmts)
                except Exception:
                    pass

        nodes.append(IAMNode(
            node_id=f"iam_user_{name.replace('@', '_').replace('.', '_')}",
            node_type="IAMUser",
            name=name,
            arn=arn,
            properties={"account_id": arn.split(":")[4] if ":" in arn else ""},
            statements=statements,
        ))

    # Parse roles
    for role in data.get("roles", []):
        arn = role.get("Arn", role.get("arn", ""))
        name = role.get("RoleName", role.get("role_name", arn.split("/")[-1] if arn else "unknown"))
        statements = []
        for policy in role.get("AttachedPolicies", role.get("policies", [])):
            policy_doc = policy.get("PolicyDocument", policy.get("document", "{}"))
            if isinstance(policy_doc, str):
                try:
                    stmts = evaluator.parse_iam_policy(policy_doc)
                    statements.extend(stmts)
                except Exception:
                    pass
            elif isinstance(policy_doc, dict):
                try:
                    stmts = evaluator.parse_iam_policy(json.dumps(policy_doc))
                    statements.extend(stmts)
                except Exception:
                    pass

        # Parse trust policy for AssumeRole relationships
        trust_policy = role.get("AssumeRolePolicyDocument", role.get("trust_policy"))
        trust_principals = []
        if trust_policy:
            if isinstance(trust_policy, str):
                try:
                    trust_doc = json.loads(trust_policy)
                except Exception:
                    trust_doc = {}
            else:
                trust_doc = trust_policy
            for stmt in trust_doc.get("Statement", []):
                if stmt.get("Effect") == "Allow":
                    principal = stmt.get("Principal", {})
                    if isinstance(principal, str):
                        trust_principals.append(principal)
                    elif isinstance(principal, dict):
                        for vals in principal.values():
                            if isinstance(vals, str):
                                trust_principals.append(vals)
                            elif isinstance(vals, list):
                                trust_principals.extend(vals)

        nodes.append(IAMNode(
            node_id=f"iam_role_{name.replace('@', '_').replace('.', '_')}",
            node_type="IAMRole",
            name=name,
            arn=arn,
            properties={
                "account_id": arn.split(":")[4] if ":" in arn else "",
                "trust_principals": trust_principals,
            },
            statements=statements,
        ))

    return nodes
