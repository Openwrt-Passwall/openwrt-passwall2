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

local function save(name, value)
	local f = assert(io.open(dir .. "/" .. name, "w"))
	f:write(value)
	f:close()
end
for _, strategy in ipairs({"roundrobin","leastconn","random","source"}) do
	settings.balancingStrategy = strategy
	local legacy = generate()
	assert(legacy:find("balance " .. strategy .. "\n", 1, true))
	assert(not legacy:find("level admin") and legacy:find("31001 weight 1 ", 1, true))
end
settings.balancingStrategy = "smart"
local smart = generate()
assert(smart:find("balance roundrobin") and smart:find("mode 600 level admin"))
assert(smart:find("31001 weight 51 ", 1, true) and smart:find("31003 weight 255 ", 1, true))
assert(smart:find("31002 weight 256 ", 1, true))
save("shared.cfg", smart)
local worker = assert(loadfile("luci-app-passwall2/root/usr/share/passwall2/haproxy_smart.lua"))
local saved = arg
arg = {}
local logic = worker()
arg = saved
local nodes = logic.targets(smart)
local key = "1181/M1-127.0.0.1:31001"
assert(nodes[key].probe == "passwall2_health_checks/check_1")
assert(not nodes["1181/B1-::1:31002"])
local function tick(status, weight, duration, failures, expected, reject)
	local csv = "# pxname,svname,status,weight,chkfail,check_duration,\n" ..
		"1181,M1-127.0.0.1:31001," .. status .. "," .. weight .. ",,,\n" ..
		"passwall2_health_checks,check_1," .. status .. ",1," .. failures .. "," .. duration .. ",\n"
	local command
	logic.adjust(nodes, csv, function(s) assert(not command); command=s; return not reject end)
	assert(command == (expected and "set server " .. key .. " weight " .. expected),
		tostring(command) .. " expected " .. tostring(expected))
end
tick("UP",51,100,0)
tick("UP",51,1000,0,13)
tick("UP",13,100,0,19)
tick("UP",51,100,1,26)
tick("DOWN",0,0,2)
tick("MAINT",0,10,2)
tick("UP",51,100,2,5,true)
tick("UP",51,100,2,5)
tick("UP",5,100,2,11)
tick("UP",50,100,2,51)
tick("DRAIN",0,100,2)
tick("UP",0,100,2)
tick("UP",51,"",2)
logic.adjust(nodes, "broken", function() error("invalid snapshot") end)
settings.health_check_type = "tcp"
rows[#rows] = nil
local tcp = generate()
assert(logic.targets(tcp)[key].probe == key)
assert(generate() == tcp)
print("PASS smart and legacy strategies, shared checks, latency, failures, gradual recovery and manual states")
for base = 1, 256 do
	local group = {[key]={base=base, probe=key}}
	local weight = base
	for round = 1, 12 do
		local prior = weight
		local ms = round == 1 and 5000 or 20
		local csv = "# pxname,svname,status,weight,chkfail,check_duration,\n" ..
			"1181,M1-127.0.0.1:31001,UP," .. prior .. ",0," .. ms .. ",\n"
		logic.adjust(group, csv, function(command)
			weight = assert(tonumber(command:match(" weight (%d+)$")))
			return true
		end)
		assert(weight >= 1 and weight <= base)
		if round == 1 then
			assert(weight == math.max(1, math.floor(base * 0.1 + 0.5)))
		else
			assert(weight >= prior and weight - prior <= math.ceil(base / 10))
		end
	end
	assert(weight == base)
end
print("PASS all 256 base weights across 3072 degradation/recovery samples")
