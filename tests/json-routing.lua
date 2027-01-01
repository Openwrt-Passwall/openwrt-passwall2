-- Lua 5.1 + dkjson. Stub UCI and process creation, not the routing compiler.
local json = require "dkjson"
local dir = assert(arg[1])
local version = arg[2] or ""
arg = {}
local base = "luci-app-passwall2/luasrc/passwall2/"
local policy = dofile(base .. "json_routing.lua")
package.loaded["luci.passwall2.json_routing"] = policy
local function clone(t) return (json.decode(json.encode(t))) end
local template = {
	[".name"]="policy", [".type"]="nodes", type="Xray", protocol="_shunt", shunt_group="TEST",
	default_node="_direct", default_proxy_tag="unused", deny="_blackhole", allow="_direct", fallback="_default"
}
local node = {[".type"]="nodes", [".name"]="profile", type="Xray", protocol="_custom", remarks="Imported", json_shunt="policy"}
local sections = {policy=template, profile=node}
local rules = {
	{[".name"]="deny", remarks="Deny", group="test", domain_list="full:blocked.test", ip_list="192.0.2.9"},
	{[".name"]="allow", remarks="Allow", group="test", domain_list="full:direct.test"},
	{[".name"]="fallback", remarks="Fallback", group="test", domain_list="full:fallback.test"},
	{[".name"]="ignored", remarks="Other", group="other", port="443"}
}
local commands, cache = {}, {}
local function get(id) return sections[id] and clone(sections[id]) end
local api = {
	get_app_version=function(name) assert(name=="xray"); return version end,
	CACHE_PATH=dir, TMP_PATH=dir, uci_get_c=get, clone=clone,
	sys={call=function(cmd) table.insert(commands,cmd); return 0 end},
	jsonc={stringify=function(t)return json.encode(t)end,parse=json.decode},
	uci_foreach_c=function(key,f) assert(key=="shunt_rules");for _,r in ipairs(rules) do f(r) end end,
	get_socks_port_by_cache=function(k)return cache[k] end,
	set_socks_port_to_cache=function(k,v)cache[k]=v end,
	get_new_port=function()return 31002 end,
	-- Upstream checks optional DNS rule constraints with api.trim(nil).
	trim=function(x)
		if type(x) ~= "string" then return "" end
		return x:match("^%s*(.-)%s*$")
	end,
	datatypes={hostname=function()return false end},is_ipv6=function()return false end,
	cleanEmptyTables=function(t)if next(t) then return t end end,
	cacheFileCompareToLogic=function()return true end
}
package.loaded["luci.passwall2.api"]=api
dofile(base .. "util_xray.lua")
local function generate(transparent)
	local config=gen_config({flag="test",node="profile",local_socks_address="127.0.0.1",local_socks_port="31001",
		redir_port=transparent and "31003" or nil,tcp_proxy_way="redirect"})
	return json.decode(config)
end
local function rejects(f,...) assert(not pcall(f,...)) end
assert(next(policy.settings(nil))==nil)
rejects(policy.settings,"invalid","policy",nil,get)
rejects(policy.settings,"first","missing",nil,get)
rejects(policy.settings,"only","profile",nil,get)
local profile={outbounds={{protocol="freedom",tag="direct"},{protocol="socks",tag="p"},{protocol="vless",tag="q"}},routing={rules={}},observatory={}}
rejects(policy.select_proxy,profile)
rejects(policy.select_proxy,profile,"direct")
rejects(policy.select_proxy,profile,"missing")
policy.apply_only(profile,"q")
assert(profile.outbounds[1].tag=="q" and #profile.outbounds==3 and not profile.routing and not profile.observatory)
profile.outbounds[2].tag="q"
rejects(policy.select_proxy,profile,"q")
node.json_routing="original"
local original=generate(true)
assert(#original.routing.rules==1 and original.outbounds[1].protocol=="socks")
node.json_routing="first"
local wrapped=generate(false)
local legacy = version == "26.11.9"
local function check_version(config)
	assert(config.version.min == (legacy and "26.11.9" or "26.12.22"))
	local found = 0
	for _, o in ipairs(config.outbounds) do
		if o.tag == "blackhole" then
			found = found + 1
			if legacy then assert(o.protocol == "blackhole" and not o.settings)
			else assert(o.protocol == "direct" and o.settings.firewall[1].action == "block") end
		elseif o.tag == "direct" then
			found = found + 1
			assert(o.settings[legacy and "finalRules" or "firewall"][1].action == "allow")
		end
	end
	assert(found == 2)
end
check_version(wrapped)
check_version(generate(true))
assert(template.default_node=="_direct")
assert(#wrapped.routing.rules==5)
for i,v in ipairs({"blackhole","blackhole","direct","default:Imported","default:Imported"}) do
	assert(wrapped.routing.rules[i].outboundTag==v)
end
assert(commands[1]:find("json_leaf=0") and commands[2]:find("json_leaf=1"))
assert(cache.json_leaf_profile and cache.profile)
assert(generate(true).routing.rules[1].outboundTag=="blackhole")
node.json_routing="only"
check_version(generate(false))
assert(#generate(false).routing.rules==5)
assert(#commands==2)
-- A policy profile must not change the matching of independent Shunts.
local ordinary=json.decode(gen_config({flag="test",node="policy",local_socks_address="127.0.0.1",local_socks_port="31001"}))
assert(ordinary.version.min=="26.12.22")
assert(#ordinary.routing.rules==1 and ordinary.routing.rules[1].outboundTag=="direct")
template.deny="missing"
rejects(generate,false)
template.deny="_blackhole"
sections.policy=nil
rejects(generate,true)
local file=assert(io.open(dir.."/outer.json","w"))
file:write(json.encode(wrapped))
file:close()
print("PASS policy, priority, cache separation, stale templates and targets")

-- Exercise the node editor and subscription form with and without a CBI prefix.
package.loaded["luci.cbi"] = {ListValue={}, Value={}}
package.loaded["luci.i18n"] = {translate=function(x) return x end}
sections.policy = template
api.uci_foreach_c = function(key, f) assert(key == "nodes"); f(template) end
local add_options = dofile(base .. "json_routing_cbi.lua")
for _, prefix in ipairs({"", "xray_"}) do
	local fields, posted, section = {}, {}, {}
	function section:option(_, name)
		local field = {option=prefix .. name}
		function field:value() end
		function field:depends(key) assert(key == prefix .. "json_routing") end
		function field:formvalue() return posted[name] end
		fields[name] = field
		return field
	end
	local editor = prefix ~= "" and {formvalue=function() return posted.raw end} or nil
	add_options(section, editor)
	local mode = fields.json_routing
	assert(mode.default == "original" and mode:validate("original") == "original")
	assert(not mode:validate("first"))
	posted.json_shunt = "policy"
	assert(mode:validate("first") == "first")
	posted.raw = '{"outbounds":[{"protocol":"direct"}]}'
	assert((mode:validate("only") == nil) == (editor ~= nil))
	posted.raw = '{"outbounds":[{"protocol":"vless","tag":"p"}]}'
	posted.json_outbound = "p"
	assert(mode:validate("only") == "only")
end
print("PASS editor and subscription validation")
