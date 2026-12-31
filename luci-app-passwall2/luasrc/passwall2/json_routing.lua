-- Routing is a local policy. Never take it from a downloaded profile.
local M = {}
local proxy = {
	vless=true, vmess=true, trojan=true, shadowsocks=true, socks=true,
	http=true, wireguard=true, hysteria=true, masque=true
}

function M.settings(mode, template, tag, get)
	if not mode or mode == "" or mode == "original" then return {} end
	assert(mode == "first" or mode == "only", "Unknown Xray JSON routing mode")
	assert(type(template) == "string" and template:match("^[%w_]+$"), "Select an Xray Shunt")
	local t = get(template)
	assert(t and t[".type"] == "nodes" and t.type == "Xray" and t.protocol == "_shunt",
		"Missing Xray Shunt")
	local result = { json_routing = mode, json_shunt = template }
	if mode == "only" and tag and tag ~= "" then result.json_outbound = tag end
	return result, t
end

-- Keep the other outbounds available for dialerProxy and proxySettings.
-- Xray uses the first outbound when there are no routing rules.
function M.select_proxy(profile, tag)
	local index, tags = nil, {}
	for i, outbound in ipairs(profile.outbounds) do
		local name = outbound.tag
		if type(name) == "string" and name ~= "" then
			assert(not tags[name], "Duplicate outbound tag")
			tags[name] = true
		end
		if proxy[outbound.protocol] and (not tag or tag == "" or tag == name) then
			assert(not index, "Select a unique JSON proxy outbound tag")
			index = i
		end
	end
	assert(index, "Missing JSON proxy outbound")
	return index
end

function M.apply_only(profile, tag)
	local index = M.select_proxy(profile, tag)
	table.insert(profile.outbounds, 1, table.remove(profile.outbounds, index))
	profile.routing = nil
	profile.observatory = nil
	profile.burstObservatory = nil
end

function M.wrapper(api, node)
	local _, template = M.settings(node.json_routing, node.json_shunt, node.json_outbound, api.uci_get_c)
	if not template then return end
	local result = api.clone(template)
	result.default_node = node[".name"]
	result.default_proxy_tag = nil
	return result
end

return M
