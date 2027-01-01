# Xray JSON routing

Create an Xray Shunt, choose a Rule Manage group and assign the desired
actions. Select this Shunt when pasting a named Xray profile (or an array)
in Node List, editing an Xray JSON node or setting a JSON subscription.
Each profile needs one SOCKS inbound and may also have an HTTP inbound.
For managed subscriptions, set the policy on the subscription so that
it survives replacement of the nodes on refresh.

| Mode | Matching Shunt rule | Unmatched traffic or Use default node |
| --- | --- | --- |
| Original JSON (default) | Shunt template unused | Original JSON routing |
| PassWall2 Rules First | Shunt action | Original JSON routing |
| PassWall2 Only | Shunt action | Selected JSON proxy without JSON routing |

The template supplies the ordered rules, not its default node or default
preproxy. Disabled rules do not match. Changes take effect when the
configuration is regenerated. The two opt-in modes route through an outer
Xray configuration and a loopback SOCKS child. A standalone SOCKS service
can therefore require one extra Xray process. Avoid nesting routed JSON
profiles. Missing templates and unresolved rule targets fail generation.

Only mode retains the original stored document. At runtime it removes
routing and observatories, moves the selected proxy to the first position
and keeps other outbounds for transport dependencies. Supply a unique
proxy tag for multiple candidates. Direct, DNS and block outbounds cannot
be selected as the default proxy. This mode does not rewrite DNS settings
in the child, replace firewall policy or enable a kill switch.

Run from the repository root with Python 3, Lua 5.1, dkjson and Xray
(tested with 26.12.31). Override LUA and XRAY to select executables.

```sh
python3 tests/json-routing.py
```

The runner uses fake UCI, CBI, LuCI syntax checking and process launch.
It exercises the actual Lua routing compiler and profile generator, then
validates generated configurations using the Xray executable. No live
router configuration or firewall changes are made.

For the two opt-in JSON Shunt modes, an exact Xray 26.11.9 installation
uses the legacy freedom/finalRules and blackhole outbounds in the wrapper.
Other versions and ordinary Shunts keep the upstream minimum of 26.12.22.
Use a compatible imported profile. The legacy child rejects newer firewall
and multiplex settings instead of silently ignoring them. Stored JSON and
its own version requirements are preserved.
