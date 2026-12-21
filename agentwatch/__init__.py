"""AgentWatch prototype: check each proposed tool call before it runs, and log the decision.

- ``gate``: decides every proposed call, writes the decision, then dispatches only ALLOWed calls.
- ``decision_event``: the typed records a check sees and the log stores.
- ``event_log``: the append-only, hash-chained log and the reader that verifies it.
- ``invoice``: the ShopDesk invoice policy, the one check used in this prototype.
"""
