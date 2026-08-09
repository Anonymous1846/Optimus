"""
Workspace & Findings Management

Multi-user workspaces with isolated graph namespaces, findings tracking
with ownership and evidence capture, and conflict resolution.
"""

import json
import uuid
import logging
from datetime import datetime, timezone
from pathlib import Path
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

logger = logging.getLogger("optimus.workspaces")

WORKSPACES_FILE = Path(__file__).parent / "workspaces.json"


class FindingStatus(str, Enum):
    OPEN = "OPEN"
    CONFIRMED = "CONFIRMED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    REMEDIATED = "REMEDIATED"
    ACCEPTED_RISK = "ACCEPTED_RISK"


@dataclass
class Finding:
    id: str
    workspace_id: str
    title: str
    description: str
    severity: str
    status: FindingStatus
    node_ids: list[str] = field(default_factory=list)
    edge_ids: list[str] = field(default_factory=list)
    evidence_notes: str = ""
    assigned_to: Optional[str] = None
    created_by: str = ""
    created_at: str = ""
    updated_at: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "workspace_id": self.workspace_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "status": self.status.value,
            "node_ids": self.node_ids,
            "edge_ids": self.edge_ids,
            "evidence_notes": self.evidence_notes,
            "assigned_to": self.assigned_to,
            "created_by": self.created_by,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass
class WorkspaceMember:
    username: str
    role: str  # "owner", "editor", "viewer"


@dataclass
class Workspace:
    id: str
    name: str
    description: str
    owner: str
    members: list[WorkspaceMember] = field(default_factory=list)
    findings: dict[str, Finding] = field(default_factory=dict)
    created_at: str = ""
    updated_at: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "owner": self.owner,
            "members": [{"username": m.username, "role": m.role} for m in self.members],
            "findings_count": len(self.findings),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


class WorkspaceStore:
    """File-backed workspace manager with conflict-aware operations."""

    def __init__(self):
        self.workspaces: dict[str, Workspace] = {}
        self._load()

    def _load(self):
        if WORKSPACES_FILE.exists():
            try:
                with open(WORKSPACES_FILE, "r") as f:
                    data = json.load(f)
                for ws_data in data:
                    members = [
                        WorkspaceMember(username=m["username"], role=m["role"])
                        for m in ws_data.get("members", [])
                    ]
                    findings = {}
                    for f_data in ws_data.get("findings", []):
                        finding = Finding(
                            id=f_data["id"],
                            workspace_id=f_data["workspace_id"],
                            title=f_data["title"],
                            description=f_data["description"],
                            severity=f_data["severity"],
                            status=FindingStatus(f_data["status"]),
                            node_ids=f_data.get("node_ids", []),
                            edge_ids=f_data.get("edge_ids", []),
                            evidence_notes=f_data.get("evidence_notes", ""),
                            assigned_to=f_data.get("assigned_to"),
                            created_by=f_data.get("created_by", ""),
                            created_at=f_data.get("created_at", ""),
                            updated_at=f_data.get("updated_at", ""),
                        )
                        findings[finding.id] = finding

                    ws = Workspace(
                        id=ws_data["id"],
                        name=ws_data["name"],
                        description=ws_data.get("description", ""),
                        owner=ws_data["owner"],
                        members=members,
                        findings=findings,
                        created_at=ws_data.get("created_at", ""),
                        updated_at=ws_data.get("updated_at", ""),
                    )
                    self.workspaces[ws.id] = ws
                logger.info(f"Loaded {len(self.workspaces)} workspaces")
            except Exception as e:
                logger.error(f"Failed to load workspaces: {e}")

    def _save(self):
        try:
            data = []
            for ws in self.workspaces.values():
                ws_data = ws.to_dict()
                ws_data["findings"] = [f.to_dict() for f in ws.findings.values()]
                data.append(ws_data)
            with open(WORKSPACES_FILE, "w") as f:
                json.dump(data, f, indent=2)
        except Exception as e:
            logger.error(f"Failed to save workspaces: {e}")

    def create_workspace(self, name: str, description: str, owner: str) -> Workspace:
        ws = Workspace(
            id=str(uuid.uuid4()),
            name=name,
            description=description,
            owner=owner,
            members=[WorkspaceMember(username=owner, role="owner")],
            created_at=datetime.now(timezone.utc).isoformat(),
            updated_at=datetime.now(timezone.utc).isoformat(),
        )
        self.workspaces[ws.id] = ws
        self._save()
        return ws

    def get_workspace(self, workspace_id: str) -> Optional[Workspace]:
        return self.workspaces.get(workspace_id)

    def list_workspaces(self, username: str) -> list[Workspace]:
        result = []
        for ws in self.workspaces.values():
            if ws.owner == username or any(m.username == username for m in ws.members):
                result.append(ws)
        return result

    def add_member(self, workspace_id: str, username: str, role: str = "editor") -> bool:
        ws = self.workspaces.get(workspace_id)
        if not ws:
            return False
        # Check if already a member
        for m in ws.members:
            if m.username == username:
                m.role = role
                self._save()
                return True
        ws.members.append(WorkspaceMember(username=username, role=role))
        ws.updated_at = datetime.now(timezone.utc).isoformat()
        self._save()
        return True

    def user_has_access(self, workspace_id: str, username: str, min_role: str = "viewer") -> bool:
        ws = self.workspaces.get(workspace_id)
        if not ws:
            return False
        role_hierarchy = {"owner": 3, "editor": 2, "viewer": 1}
        min_level = role_hierarchy.get(min_role, 0)
        for m in ws.members:
            if m.username == username:
                return role_hierarchy.get(m.role, 0) >= min_level
        return False

    # ─────────────────────────────────────────────
    # Findings Management
    # ─────────────────────────────────────────────

    def create_finding(
        self,
        workspace_id: str,
        title: str,
        description: str,
        severity: str,
        node_ids: list[str],
        edge_ids: list[str],
        evidence_notes: str,
        created_by: str,
    ) -> Optional[Finding]:
        ws = self.workspaces.get(workspace_id)
        if not ws:
            return None

        now = datetime.now(timezone.utc).isoformat()
        finding = Finding(
            id=str(uuid.uuid4()),
            workspace_id=workspace_id,
            title=title,
            description=description,
            severity=severity,
            status=FindingStatus.OPEN,
            node_ids=node_ids,
            edge_ids=edge_ids,
            evidence_notes=evidence_notes,
            created_by=created_by,
            created_at=now,
            updated_at=now,
        )
        ws.findings[finding.id] = finding
        ws.updated_at = now
        self._save()
        return finding

    def update_finding(
        self,
        workspace_id: str,
        finding_id: str,
        updates: dict,
    ) -> Optional[Finding]:
        ws = self.workspaces.get(workspace_id)
        if not ws:
            return None

        finding = ws.findings.get(finding_id)
        if not finding:
            return None

        if "status" in updates:
            finding.status = FindingStatus(updates["status"])
        if "assigned_to" in updates:
            finding.assigned_to = updates["assigned_to"]
        if "evidence_notes" in updates:
            finding.evidence_notes = updates["evidence_notes"]
        if "severity" in updates:
            finding.severity = updates["severity"]
        if "title" in updates:
            finding.title = updates["title"]
        if "description" in updates:
            finding.description = updates["description"]

        finding.updated_at = datetime.now(timezone.utc).isoformat()
        ws.updated_at = finding.updated_at
        self._save()
        return finding

    def list_findings(
        self,
        workspace_id: str,
        status_filter: Optional[str] = None,
        severity_filter: Optional[str] = None,
    ) -> list[Finding]:
        ws = self.workspaces.get(workspace_id)
        if not ws:
            return []

        findings = list(ws.findings.values())

        if status_filter:
            findings = [f for f in findings if f.status.value == status_filter]
        if severity_filter:
            findings = [f for f in findings if f.severity == severity_filter]

        return findings

    def delete_workspace(self, workspace_id: str) -> bool:
        if workspace_id in self.workspaces:
            del self.workspaces[workspace_id]
            self._save()
            return True
        return False


# Singleton
workspace_store = WorkspaceStore()
