local cbi = require "luci.cbi"
local ListValue, Value = cbi.ListValue, cbi.Value
local translate = require("luci.i18n").translate
local api = require "luci.passwall2.api"
local policy = require "luci.passwall2.json_routing"

return function(s, profile)
	local mode = s:option(ListValue, "json_routing", translate("Apply PassWall2 Routing Rules"))
	mode.default = "original"
	mode:value("original", translate("Original JSON"))
	mode:value("first", translate("PassWall2 Rules First"))
	mode:value("only", translate("PassWall2 Only"))
	mode.description = translate("Matched Shunt rules take priority. Unmatched traffic uses the JSON profile. Only mode ignores its routing and selects a single proxy outbound.")
	local template = s:option(ListValue, "json_shunt", translate("Xray Shunt"))
	template:value("", translate("Select an Xray Shunt"))
	api.uci_foreach_c("nodes", function(n)
		if n.type == "Xray" and n.protocol == "_shunt" then
			template:value(n[".name"], n.remarks or n[".name"])
		end
	end)
	template:depends(mode.option, "first")
	template:depends(mode.option, "only")
	local tag = s:option(Value, "json_outbound", translate("JSON proxy outbound tag"))
	tag:depends(mode.option, "only")
	tag.description = translate("Required if the profile has multiple proxy outbounds.")
	function mode.validate(self, value, section)
		local selected = template:formvalue(section)
		local target = tag:formvalue(section)
		if not pcall(policy.settings, value, selected, target, api.uci_get_c) then
			return nil, translate("Select an existing Xray Shunt.")
		end
		if profile and value == "only" then
			local function check()
				local data = api.jsonc.parse(profile:formvalue(section))
				policy.select_proxy(data, target)
			end
			if not pcall(check) then return nil, translate("Select a unique JSON proxy outbound tag.") end
		end
		return value
	end
end
