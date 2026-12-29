"""Action capabilities shared by the monitor and the observer."""
import os


DEFAULT_ACTION_CAPABILITIES = frozenset({"station.read", "steer", "deploy"})
ACTION_CAPABILITIES = DEFAULT_ACTION_CAPABILITIES


def valid_action_capabilities(value):
    return (isinstance(value, list)
            and len(value) <= len(ACTION_CAPABILITIES)
            and all(isinstance(action, str) and action in ACTION_CAPABILITIES for action in value)
            and len(value) == len(set(value)))


def configured_actions(enabled):
    value = os.environ.get("OBSERVER_ACTIONS")
    if value is None:
        return DEFAULT_ACTION_CAPABILITIES if enabled else frozenset()
    actions = [action.strip() for action in value.split(",")] if value else []
    if not valid_action_capabilities(actions):
        raise ValueError("OBSERVER_ACTIONS must list each of station.read, steer and deploy at most once.")
    if actions and not enabled:
        raise ValueError("OBSERVER_ACTIONS requires TELEMETRY_DEPLOY=1 and an enabled observer exchange.")
    return frozenset(actions)


def observer_supports(snapshot, action):
    capabilities = snapshot.get("action_capabilities")
    return valid_action_capabilities(capabilities) and action in capabilities
