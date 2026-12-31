-- Run with Lua 5.1 from the repository root. Exercise the actual CBI
-- validation callback without starting ubus or modifying the host firewall.
local path = "luci-app-passwall2/luasrc/model/cbi/passwall2/client/global.lua"
local file = assert(io.open(path))
local source = file:read("*a")
file:close()
local callback = assert(source:match("(function enabled%.validate.-\n\tend)"))
local defaults = {}
local enabled = {}
local env = {
	ipairs = ipairs,
	enabled = enabled,
	translate = function(text) return text end,
	api = { uci = { foreach = function(_, config, section, visit)
		assert(config == "firewall" and section == "defaults")
		for _, row in ipairs(defaults) do visit(row) end
	end } }
}
setfenv(assert(loadstring(callback)), env)()
for _, key in ipairs({"flow_offloading", "flow_offloading_hw"}) do
	for _, value in ipairs({"1", "yes", "on", "true", "enabled"}) do
		defaults = {{}, {[key] = value}}
		local result, err = enabled:validate("1")
		assert(result == nil and err)
		assert(enabled:validate("0") == "0")
	end
	for _, value in ipairs({"0", "no", "off", "false", "disabled"}) do
		defaults = {{[key] = value}}
		assert(enabled:validate("1") == "1")
	end
end
print("PASS_OFFLOAD_VALIDATION")
