"""
Breach and Attack Simulation (BAS) Framework

Defines interfaces and scheduling for controlled exploit validation.
This is a framework stub — it ships ONLY passive, safe validators
(port reachability, header checks). Active exploit modules require
isolated sandboxed execution environments and explicit user opt-in.
"""

import asyncio
import uuid
import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Optional

logger = logging.getLogger("optimus.bas")


class ValidationStatus(str, Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    TIMED_OUT = "TIMED_OUT"
    CANCELLED = "CANCELLED"


class ValidationResult(str, Enum):
    CONFIRMED = "CONFIRMED"           # Path is exploitable
    NOT_EXPLOITABLE = "NOT_EXPLOITABLE"  # Path exists but exploit fails
    INCONCLUSIVE = "INCONCLUSIVE"     # Could not determine
    ERROR = "ERROR"                   # Validator error
    TIMED_OUT = "TIMED_OUT"           # Exceeded timeout


@dataclass
class ValidationTask:
    id: str
    path_id: str
    edge_id: str
    technique_id: str
    validator_name: str
    status: ValidationStatus = ValidationStatus.PENDING
    result: Optional[ValidationResult] = None
    result_detail: str = ""
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    audit_log: list[str] = field(default_factory=list)

    def log(self, message: str):
        timestamp = datetime.now(timezone.utc).isoformat()
        entry = f"[{timestamp}] {message}"
        self.audit_log.append(entry)
        logger.info(f"BAS Task {self.id}: {message}")


@dataclass
class TaskGroup:
    id: str
    path_id: str
    tasks: list[ValidationTask] = field(default_factory=list)
    status: ValidationStatus = ValidationStatus.PENDING
    created_at: str = ""
    completed_at: Optional[str] = None

    @property
    def summary(self) -> dict:
        results = {}
        for task in self.tasks:
            if task.result:
                results[task.result.value] = results.get(task.result.value, 0) + 1
        return {
            "id": self.id,
            "path_id": self.path_id,
            "status": self.status.value,
            "task_count": len(self.tasks),
            "results": results,
            "created_at": self.created_at,
            "completed_at": self.completed_at,
        }


class BaseValidator(ABC):
    """
    Abstract base class for BAS validators.

    All validators MUST:
    1. Return True from is_safe() or the framework refuses to run them
    2. Implement validate() with the actual validation logic
    3. Implement rollback() for cleanup after validation
    """

    name: str = "BaseValidator"
    description: str = ""
    is_passive: bool = True  # Passive validators only observe; active ones modify state

    @abstractmethod
    async def validate(
        self,
        source_node: dict,
        target_node: dict,
        edge: dict,
        credentials: Optional[dict] = None,
    ) -> tuple[ValidationResult, str]:
        """
        Execute the validation check.
        Returns (result, detail_message).
        """
        ...

    def is_safe(self) -> bool:
        """Must return True or the framework refuses to run this validator."""
        return self.is_passive

    async def rollback(self):
        """Cleanup after validation. Override for active validators."""
        pass


class ValidationScheduler:
    """
    Manages sequential execution of validation tasks with timeout enforcement
    and full audit logging.
    """

    def __init__(self, default_timeout: int = 30):
        self.default_timeout = default_timeout
        self.task_groups: dict[str, TaskGroup] = {}
        self.validators: dict[str, BaseValidator] = {}

    def register_validator(self, validator: BaseValidator):
        """Register a validator by its name."""
        self.validators[validator.name] = validator
        logger.info(f"Registered BAS validator: {validator.name} (safe={validator.is_safe()})")

    def get_validator(self, name: str) -> Optional[BaseValidator]:
        return self.validators.get(name)

    def list_validators(self) -> list[dict]:
        return [
            {
                "name": v.name,
                "description": v.description,
                "is_passive": v.is_passive,
                "is_safe": v.is_safe(),
            }
            for v in self.validators.values()
        ]

    async def schedule_validation(
        self,
        path_id: str,
        path_edges: list[dict],
        mem_nodes: dict,
        validator_names: Optional[list[str]] = None,
    ) -> TaskGroup:
        """
        Schedule validation tasks for each edge in a path.
        Executes sequentially (no parallel exploit attempts).
        """
        group_id = str(uuid.uuid4())
        group = TaskGroup(
            id=group_id,
            path_id=path_id,
            created_at=datetime.now(timezone.utc).isoformat(),
        )

        # Determine which validators to use
        if validator_names:
            validators = [
                self.validators[n] for n in validator_names
                if n in self.validators
            ]
        else:
            # Default: use all safe validators
            validators = [v for v in self.validators.values() if v.is_safe()]

        # Create tasks for each edge
        for edge in path_edges:
            for validator in validators:
                if not validator.is_safe():
                    logger.warning(f"Skipping unsafe validator: {validator.name}")
                    continue

                task = ValidationTask(
                    id=str(uuid.uuid4()),
                    path_id=path_id,
                    edge_id=edge.get("id", ""),
                    technique_id=edge.get("type", ""),
                    validator_name=validator.name,
                )
                group.tasks.append(task)

        self.task_groups[group_id] = group

        # Execute asynchronously
        asyncio.create_task(self._execute_group(group, mem_nodes))

        return group

    async def _execute_group(self, group: TaskGroup, mem_nodes: dict):
        """Execute all tasks in a group sequentially."""
        group.status = ValidationStatus.RUNNING

        for task in group.tasks:
            validator = self.validators.get(task.validator_name)
            if not validator:
                task.status = ValidationStatus.FAILED
                task.result = ValidationResult.ERROR
                task.result_detail = f"Validator '{task.validator_name}' not found"
                continue

            task.status = ValidationStatus.RUNNING
            task.started_at = datetime.now(timezone.utc).isoformat()
            task.log(f"Starting validation with {task.validator_name}")

            # Parse edge info to get source/target nodes
            edge_parts = task.edge_id.split("->")
            source_id = edge_parts[0] if edge_parts else ""
            target_id = edge_parts[1].split(":")[0] if len(edge_parts) > 1 else ""

            source_node = mem_nodes.get(source_id, {})
            target_node = mem_nodes.get(target_id, {})

            try:
                result, detail = await asyncio.wait_for(
                    validator.validate(source_node, target_node, {"id": task.edge_id}),
                    timeout=self.default_timeout,
                )
                task.result = result
                task.result_detail = detail
                task.status = ValidationStatus.COMPLETED
                task.log(f"Completed: {result.value} — {detail}")

            except asyncio.TimeoutError:
                task.result = ValidationResult.TIMED_OUT
                task.result_detail = f"Validation timed out after {self.default_timeout}s"
                task.status = ValidationStatus.TIMED_OUT
                task.log(f"Timed out after {self.default_timeout}s")

            except Exception as e:
                task.result = ValidationResult.ERROR
                task.result_detail = f"Validator error: {str(e)}"
                task.status = ValidationStatus.FAILED
                task.log(f"Error: {str(e)}")

            finally:
                task.completed_at = datetime.now(timezone.utc).isoformat()
                # Always attempt rollback
                try:
                    await validator.rollback()
                except Exception as e:
                    task.log(f"Rollback error: {str(e)}")

        group.status = ValidationStatus.COMPLETED
        group.completed_at = datetime.now(timezone.utc).isoformat()

    def get_task_group(self, group_id: str) -> Optional[TaskGroup]:
        return self.task_groups.get(group_id)

    def list_task_groups(self) -> list[dict]:
        return [g.summary for g in self.task_groups.values()]


# Singleton scheduler
scheduler = ValidationScheduler()
