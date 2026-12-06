from dataclasses import dataclass
from datetime import datetime, timezone
from threading import Lock
from typing import Dict, Optional


@dataclass(frozen=True)
class ImmutableGoal:
    session_id: str
    organization_id: str
    user_id: Optional[str]
    original_goal: str
    locked_at: datetime


class UserGoalRegister:
    """Stores the original user request as immutable trusted context per session."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._goals: Dict[str, ImmutableGoal] = {}

    def register_goal(
        self,
        session_id: str,
        organization_id: str,
        original_goal: str,
        user_id: Optional[str] = None,
    ) -> ImmutableGoal:
        key = f"{organization_id}:{session_id}"
        with self._lock:
            # Never overwrite an already-locked session goal from untrusted downstream steps
            if key not in self._goals:
                self._goals[key] = ImmutableGoal(
                    session_id=session_id,
                    organization_id=organization_id,
                    user_id=user_id,
                    original_goal=original_goal.strip(),
                    locked_at=datetime.now(timezone.utc),
                )
            return self._goals[key]

    def get_goal(self, session_id: str, organization_id: str) -> Optional[ImmutableGoal]:
        return self._goals.get(f"{organization_id}:{session_id}")


goal_register = UserGoalRegister()
