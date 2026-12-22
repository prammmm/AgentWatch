"""AgentWatch security console: a local web page over the real gate, for demonstrations.

- ``catalog``: the synthetic ShopDesk world, the demonstration scenarios and display text.
- ``engine``: one fresh gate, event log and mock outbox per submission, plus audit tools.
- ``server``: a loopback-only web server (standard library) that serves the page and the API.

Every decision shown by the console comes from ``agentwatch.gate`` and ``agentwatch.invoice``.
"""
