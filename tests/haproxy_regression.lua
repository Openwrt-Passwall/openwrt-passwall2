-- Run from repository root with Lua 5.1 and a temporary directory argument.
local dir = assert(arg[1])
local generator = "luci-app-passwall2/root/usr/share/passwall2/haproxy.lua"
local rows, settings = {}, {console_port="1188", bind_local="1"}
local api = {
	appname="passwall2", fs={mkdir=function() end},
	get_args=function() return {["-path"]=dir, ["-conf"]="config.cfg"} end,
	sys={exec=function(cmd)
		if cmd:find("cpuinfo") then return "1" end
		local pipe = assert(io.popen(cmd))
		local result = pipe:read("*a")
		pipe:close()
		return result
	end, call=function() error("unexpected route or helper") end},
	i18n={translatef=string.format, translate=function(s) return s end},
	log=function() end, trim=function(s) return s:match("^%s*(.-)%s*$") end,
	is_ipv6=function(s) return s == "::1" end,
	is_ip=function(s) return not s:find("example") end,
	uci_get_c=function(_, key) return settings[key] end,
	uci_foreach_c=function(_, callback) for _, row in ipairs(rows) do callback(row) end end,
	set_cache_var=function() end
}
package.loaded["luci.passwall2.api"] = api
local function add(address, weight, backup)
	rows[#rows+1] = {enabled="1", lbss=address, haproxy_port="1181",
		lbweight=weight, backup=backup, export="0"}
end
local function generate()
	dofile(generator)
	local file = assert(io.open(dir .. "/config.cfg"))
	local result = file:read("*a")
	file:close()
	return result
end
add("127.0.0.1:31001", "1")
add("[::1]:31002", "256", "1")
local first = generate()
assert(not first:find("maxconn 60000", 1, true))
assert(generate() == first, "repeated generation appended stale configuration")
assert(first:find("[::1]:31002 weight 256", 1, true) and first:find("backup"))
add("127.0.0.1:31003")
for _, weight in ipairs({"0", "257", "1.5", "bad"}) do
	add("127.0.0.1:31004", weight)
end
add("missing_node", "5")
add("127.0.0.1:65536", "5")
local config = generate()
assert(config:find("127.0.0.1:31003 weight 5", 1, true))
assert(not config:find("31004") and not config:find("missing_node") and not config:find("65536"))
assert(select(2, config:gsub("server [MB]", "")) == 3)
local out = assert(io.open(dir .. "/tcp.cfg", "w"))
out:write(config)
out:close()
settings.health_check_type = "script_logic"
add("127.0.0.1:31001", "5")
local shared = generate()
assert(select(2, shared:gsub("track passwall2_health_checks/check_1", "")) == 2)
assert(select(2, shared:gsub("server check_1 ", "")) == 1)
print("PASS HAProxy regeneration, weights, endpoints, backup and shared checks")
