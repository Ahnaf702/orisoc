"""The assistant for analysts.

A question becomes a plan of read-only tools, by fixed rules or by a language model. The tools
collect evidence from the databases of the tenant, with the permissions of the person who asks.
Then rules or a model write the answer, and every fact in it has to name its evidence.
"""
