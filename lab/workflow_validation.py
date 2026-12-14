
from enum import Enum

from modules.a06_insecure_design.detectors.workflow_validation import (
    WorkflowDecision,
    WorkflowObservation,
)


class WorkflowLabMode(str, Enum):
    """Supported laboratory application modes."""

    SECURE = "Secure"
    INSECURE = "Insecure"
    AMBIGUOUS = "Ambiguous"


LAB_ENDPOINT = "/a06/workflow/simulation"

LAB_URL = "http://127.0.0.1:5000" + LAB_ENDPOINT

REQUIRED_STEPS = (
    "Create",
    "Verify",
    "Approve",
)

ALLOWED_TRANSITIONS = (
    ("Draft", "Reviewed"),
    ("Reviewed", "Completed"),
)


def simulate_workflow(
    mode: WorkflowLabMode,
    *,
    steps: tuple[str, ...] = (),
    transitions: tuple[tuple[str, str], ...] = (),
    completion_attempted: bool = False,
) -> WorkflowObservation:
    """
    Simulate a fictional document approval workflow.

    No network requests, database writes, real transactions,
    or external application operations are performed.
    """

    if not isinstance(mode, WorkflowLabMode):
        raise TypeError("Invalid workflow laboratory mode.")

    if type(completion_attempted) is not bool:
        raise TypeError(
            "completion_attempted must be boolean."
        )

    # Validate the supplied observation structure before
    # evaluating the simulated application behavior.

    WorkflowObservation(
        affected_url=LAB_URL,
        decision=WorkflowDecision.UNKNOWN,
        attempted_steps=steps,
        attempted_transitions=transitions,
        completion_attempted=completion_attempted,
    )

    def observation(decision, completed):

        return WorkflowObservation(
            affected_url=LAB_URL,
            decision=decision,
            attempted_steps=steps,
            attempted_transitions=transitions,
            completion_attempted=completion_attempted,
            completed=completed,
            same_workflow=True,
            context_verified=True,
            complete_observation=True,
        )

    if mode == WorkflowLabMode.AMBIGUOUS:

        return observation(
            WorkflowDecision.UNKNOWN,
            None,
        )

    if mode == WorkflowLabMode.INSECURE:

        return observation(
            WorkflowDecision.ACCEPTED,
            completion_attempted,
        )

    # Secure application simulation.
    #
    # Track the application state independently of the
    # detector's rule evaluation logic.

    progress = 0

    for step in steps:

        if progress >= len(REQUIRED_STEPS):

            return observation(
                WorkflowDecision.REJECTED,
                False,
            )

        expected_step = REQUIRED_STEPS[progress]

        if step != expected_step:

            return observation(
                WorkflowDecision.REJECTED,
                False,
            )

        progress += 1

    # Simulate a state machine.

    current_state = "Draft"

    next_states = {
        "Draft": "Reviewed",
        "Reviewed": "Completed",
    }

    for source, destination in transitions:

        if source != current_state:

            return observation(
                WorkflowDecision.REJECTED,
                False,
            )

        expected_destination = next_states.get(
            current_state
        )

        if destination != expected_destination:

            return observation(
                WorkflowDecision.REJECTED,
                False,
            )

        current_state = destination

    # Completion requires every mandatory step.

    if completion_attempted:

        if progress != len(REQUIRED_STEPS):

            return observation(
                WorkflowDecision.REJECTED,
                False,
            )

        if transitions and current_state != "Completed":

            return observation(
                WorkflowDecision.REJECTED,
                False,
            )

    return observation(
        WorkflowDecision.ACCEPTED,
        completion_attempted,
    )
