-- Run from the repository root: lua tests/acl_regression.lua
-- Only UCI, port allocation and filesystem calls are mocked; execute the
-- actual ACL generator and inspect its generated shell parameters.
local script = arg[1] or "luci-app-passwall2/root/usr/share/passwall2/app_acl.lua"
local count = 0
local function check(condition, message)
	assert(condition, message)
end

local function run(global_enabled, global_node, rules, extra)
	local files, cache, result = {}, {}, nil
	if extra == "stale" then
		files["/mock/a/source_list"] = "ip:192.0.2.99"
		files["/mock/a/var"] = 'node="old"\n'
		files["/mock/acl_node_a"] = 'node="old" '
	end
	local next_port = 2000
	local global = {enabled = global_enabled, node = global_node,
		acl_enable = "1", localhost_proxy = "1", client_proxy = "1"}
	local nodes = {
		main = {[".type"] = "nodes", [".name"] = "main", remarks = "Main"},
		other = {[".type"] = "nodes", [".name"] = "other", remarks = "Other"},
		invalid = {[".type"] = "subscribe_list"}
	}
	local api = {
		TMP_ACL_PATH = "/mock",
		jsonc = {stringify = function(data) result = data; return "" end},
		sys = {call = function() return 0 end},
		i18n = {translatef = function(s) return s end},
		uci_get_c = function(section, option)
			if section == "@global[0]" then return global[option] end
			if section == "@global_forwarding[0]" then return nil end
			return nodes[section]
		end,
		uci_foreach_c = function(_, callback)
			for _, rule in ipairs(rules) do callback(rule) end
		end,
		get_new_port = function()
			next_port = next_port + 1
			if extra == "no_ports" or (extra == "no_dns_port" and next_port == 2002) then return nil end
			return next_port
		end,
		parseDNS = function() return "1.1.1.1", 53 end,
		set_cache_var = function(k, v) cache[k] = v end,
		iprange = function(value) return value == "192.0.2.1-192.0.2.5" end,
		ip_or_mac = function(value)
			if value:match("^192%.0%.2%.%d+$") then return "ip" end
			if value == "00:11:22:33:44:55" then return "mac" end
			return ""
		end
	}
	local old_open, old_print = io.open, print
	package.loaded["luci.passwall2.api"] = api
	io.open = function(path, mode)
		assert(mode == "a" or mode == "w")
		files[path] = mode == "w" and "" or files[path] or ""
		return {
			write = function(_, data) files[path] = files[path] .. data end,
			close = function() end
		}
	end
	print = function() end
	local ok, err = pcall(dofile, script)
	io.open, print = old_open, old_print
	count = count + 1
	return ok, err, result, files, cache
end

local function rule(name, mode, node, both_bypassed)
	return {[".name"] = name, enabled = "1", mode = mode, node = node,
		remarks = name, sources = {"192.0.2.10"},
		tcp_no_redir_ports = both_bypassed and "1:65535" or "",
		udp_no_redir_ports = both_bypassed and "1:65535" or ""}
end

local function verify_shared(enabled, rules, expected)
	local ok, err, result, files = run(enabled, "main", rules)
	check(ok, tostring(err))
	check(#result.node_order == expected, "wrong number of scheduled nodes")
	local default = result.acl[#result.acl]
	check(default.local_proxy == enabled and default.client_proxy == enabled,
		"default proxy scope differs from global enable setting")
	if expected > 0 then
		check(files["/mock/acl_node_acl_default"], "shared core parameters missing")
	end
	for i, r in ipairs(rules) do
		local acl = result.acl[i]
		if r.mode == "2" and r.tcp_no_redir_ports ~= "1:65535" then
			check(acl.use == "acl_default", "shared ACL must use global node")
			check(files["/mock/" .. r[".name"] .. "/var"]:find('node="main"', 1, true),
				"shared ACL references wrong node")
		end
	end
end

verify_shared("0", {rule("a", "2")}, 1)
verify_shared("0", {rule("a", "2"), rule("b", "2", "other")}, 1)
verify_shared("1", {rule("a", "2", "other"), rule("b", "2")}, 1)
verify_shared("1", {}, 1)
verify_shared("0", {}, 0)
verify_shared("0", {rule("a", "2", "other", true)}, 0)

for _, missing in ipairs({"missing", "invalid", ""}) do
	local ok, err, _, files = run("0", missing, {rule("a", "2")})
	check(not ok and tostring(err):find("global node", 1, true), "missing global node not diagnosed")
	check(next(files) == nil, "invalid ACL must not write partial config")
	local ok2, err2, result, files2 = run("0", missing, {rule("a", "1", "other")})
	check(ok2, tostring(err2))
	check(#result.node_order == 1 and files2["/mock/acl_node_a"], "explicit ACL should still work")
	local default = result.acl[#result.acl]
	check(default.local_proxy == "0" and default.client_proxy == "0", "unexpected default proxy")
end

local ok, err, result, files = run("0", "main", {rule("a", "1", "other"), rule("b", "2")})
check(ok, tostring(err))
check(#result.node_order == 2 and files["/mock/acl_node_a"] and files["/mock/acl_node_acl_default"],
	"mixed ACLs must start both cores")
check(result.acl[1].use == "a" and result.acl[2].use == "acl_default", "incorrect ACL mapping")

for _, failure in ipairs({"no_ports", "no_dns_port"}) do
	local ok2, err2, _, files2 = run("0", "main", {rule("a", "2")}, failure)
	check(not ok2 and tostring(err2):find("port", 1, true), "port exhaustion not diagnosed")
	check(next(files2) == nil, "port exhaustion must not write partial config")
end
local ok3, err3, result3 = run("0", nil, {rule("a", "0", "other"), rule("b", "2", nil, true)})
check(ok3, tostring(err3))
check(#result3.node_order == 0, "bypassed ACLs must not start a proxy")
for _, source in ipairs({{"invalid"}, {"192.0.2.10", "invalid"}, {"ipset:"}, {12}}) do
	local a = rule("a", "1", "other")
	a.sources = source
	local success, why, _, generated = run("0", "main", {a})
	check(not success and tostring(why):find("source", 1, true), "invalid source not diagnosed")
	check(next(generated) == nil, "invalid source generated partial configuration")
end

for _, source in ipairs({{}, "", "192.0.2.10", {"192.0.2.10", "ipset:lanlist", "192.0.2.1-192.0.2.5", "00:11:22:33:44:55"}}) do
	local a = rule("a", "1", "other")
	a.sources = source
	local success, why, _, generated = run("0", "main", {a})
	check(success, tostring(why))
	local expected = #source == 0 and "any" or type(source) == "string" and "ip:192.0.2.10"
		or "ip:192.0.2.10\nipset:lanlist\niprange:192.0.2.1-192.0.2.5\nmac:00:11:22:33:44:55"
	check(generated["/mock/a/source_list"] == expected, "source selection changed")
end

for _, missing in ipairs({"missing", "invalid", ""}) do
	local success, why, _, generated = run("0", "main", {rule("a", "1", missing)})
	check(not success and tostring(why):find("node", 1, true), "explicit proxy without valid node not diagnosed")
	check(next(generated) == nil, "invalid node generated partial configuration")
end

local success, why, _, generated = run("0", "main", {rule("a", "1", "other")}, "stale")
check(success, tostring(why))
check(generated["/mock/a/source_list"] == "ip:192.0.2.10", "stale source filter retained")
check(not generated["/mock/a/var"]:find('node="old"', 1, true), "stale ACL variable retained")
check(not generated["/mock/acl_node_a"]:find('node="old"', 1, true), "stale core arguments retained")

print("PASS: " .. count .. " ACL scenarios")
