#!/usr/bin/lua
-- Preserve empty objects, arrays and JSON nulls in user-supplied profiles.
local json = require "dkjson"
local jsonc = require "luci.jsonc"
local object_mt = { __jsontype = "object" }
local array_mt = { __jsontype = "array" }
local default_assets = "/usr/share/v2ray/"
local limit = 2 * 1024 * 1024
local phase = "reading input"
local directory, temporary

-- dkjson 2.5 interprets a numeric "n" member as a Lua array length.
-- Keep it a JSON number without allowing it to expand into an array of nulls.
local number_mt = { __tojson = function(v) return string.format("%.17g", v[1]) end }

local function check_values(t)
	for key, value in pairs(t) do
		if type(value) == "table" and value ~= json.null then
			check_values(value)
		elseif type(value) == "number" then
			assert(math.abs(value) < math.huge)
			if key == "n" or tonumber(tostring(value)) ~= value then
				t[key] = setmetatable({ value }, number_mt)
			end
		end
	end
end

local function decode(raw)
	-- Use LuCI's parser for syntax and nesting limits. dkjson alone accepts
	-- missing commas. Avoid parser:get() here: both {} and [] become empty
	-- Lua tables, and null becomes nil, dropping keys and trailing elements.
	assert(jsonc.new():parse(raw))
	local value, pos, err = json.decode(raw, 1, json.null, object_mt, array_mt)
	assert(not err and not raw:find("%S", pos) and type(value) == "table")
	check_values(value)
	return value
end

local function shellquote(value)
	return "'" .. value:gsub("'", "'\\''") .. "'"
end

local function validate(profile)
	assert(getmetatable(profile) == object_mt)
	assert(getmetatable(profile.outbounds) == array_mt and #profile.outbounds > 0)
	assert(getmetatable(profile.inbounds) == array_mt)
	assert(not (profile.api or profile.metrics or profile.reverse or profile.services))
	local socks, http
	for _, inbound in ipairs(profile.inbounds) do
		assert(getmetatable(inbound) == object_mt)
		if inbound.protocol == "socks" then
			assert(not socks)
			socks = inbound
		else
			assert(inbound.protocol == "http" and not http)
			http = inbound
		end
	end
	assert(socks)
	return socks, http
end

local function listener_port(value)
	local digits = tostring(value)
	assert(#digits <= 5 and digits:match("^%d+$"))
	local port = tonumber(digits, 10)
	assert(port > 0 and port <= 65535)
	return port
end

local function configure(inbound, args)
	local prefix = "local_" .. inbound.protocol .. "_"
	local user, pass = args[prefix .. "username"], args[prefix .. "password"]
	local address = args[prefix .. "address"]
	assert(address == nil or type(address) == "string")
	inbound.listen = address and address ~= "" and address or "127.0.0.1"
	inbound.port = listener_port(args[prefix .. "port"])
	local settings = setmetatable({}, object_mt)
	if (user ~= nil and user ~= "") or (pass ~= nil and pass ~= "") then
		assert(type(user) == "string" and user ~= "" and type(pass) == "string" and pass ~= "")
		settings.accounts = { { user = user, pass = pass } }
	end
	if inbound.protocol == "socks" then
		settings.auth = settings.accounts and "password" or "noauth"
		settings.udp = true
	end
	inbound.settings = settings
end

local function object_or_empty(value)
	if value == nil or value == json.null then return {} end
	assert(getmetatable(value) == object_mt)
	return value
end

local function generate(profile, args)
	local socks, http = validate(profile)
	if args.json_routing == "only" then
		require("luci.passwall2.json_routing").apply_only(profile, args.json_outbound)
	end
	configure(socks, args)
	if args.local_http_port and args.local_http_port ~= "" then
		if not http then
			local base = socks.tag
			if not base or base == "" or base == json.null then base = "passwall2" end
			local tag = base .. "-http"
			http = { protocol = "http", tag = tag }
			table.insert(profile.inbounds, http)
			for _, rule in ipairs(profile.routing and profile.routing.rules or {}) do
				local tags = rule.inboundTag
				if type(socks.tag) == "string" and socks.tag ~= "" and getmetatable(tags) == array_mt then
					local match, exists = false, false
					for _, name in ipairs(tags) do
						if name == socks.tag then match = true end
						if name == tag then exists = true end
					end
					if match and not exists then table.insert(tags, tag) end
				end
			end
		end
		configure(http, args)
		assert(http.port ~= socks.port)
	else
		profile.inbounds = { socks }
	end
	local level = args.loglevel
	if not level or level == "warn" or level == "" then level = "warning" end
	profile.log = { loglevel = level }
	profile.env = { XRAY_LOCATION_ASSET = args.asset_location or default_assets }
	for _, outbound in ipairs(profile.outbounds) do
		assert(getmetatable(outbound) == object_mt)
		if args.json_core_version == "26.11.9" and type(outbound.settings) == "table" then
			-- Reject unsupported policies rather than silently dropping them.
			assert(not outbound.settings.firewall and not outbound.settings.multiplex,
				"JSON Shunt firewall and multiplex require a newer Xray")
		end
		local stream = object_or_empty(outbound.streamSettings)
		stream.sockopt = object_or_empty(stream.sockopt)
		stream.sockopt.mark = 255 -- PassWall2 requires this exact mark to avoid routing loops.
		outbound.streamSettings = stream
	end
	return profile
end

local function parse(source, assets, core)
	phase = "validating the profile list"
	local profiles = getmetatable(source) == array_mt and source or { source }
	assert(#profiles > 0 and #profiles <= 100)
	local names, nodes = {}, {}
	phase = "creating the private validation file"
	local process = assert(io.popen("mktemp -d /tmp/passwall2-json-check.XXXXXX", "r"))
	local path = process:read("*l")
	process:close()
	assert(path and path:match("^/tmp/passwall2%-json%-check%.[%w]+$"))
	directory = path
	temporary = directory .. "/config.json"
	local created = os.execute("umask 077; : > " .. shellquote(temporary))
	assert(created == 0 or created == true)
	local command = "XRAY_LOCATION_ASSET=" .. shellquote(assets) .. " " .. shellquote(core) ..
		" run -test -format json -config " .. shellquote(temporary) .. " >/dev/null 2>&1"
	for i, profile in ipairs(profiles) do
		phase = "validating profile " .. i
		local name = profile.remarks
		if not name or name == "" or name == json.null then name = profile.name end
		assert(type(name) == "string")
		name = name:gsub("^%s+", ""):reverse():gsub("^%s+", ""):reverse()
		assert(name ~= "" and not name:find("[%c]") and not names[name])
		names[name] = true
		-- Save the original before replacing the runtime listeners and socket marks.
		local preserved = json.encode(profile)
		assert(#preserved <= limit)
		local config = generate(profile, { local_socks_port = 10808, asset_location = assets })
		phase = "checking profile " .. i
		local encoded = json.encode(config)
		local file = assert(io.open(temporary, "w"))
		local written = file:write(encoded)
		assert(file:close() and written)
		local status = os.execute(command)
		assert(status == 0 or status == true)
		nodes[i] = { type = "Xray", protocol = "_custom", remarks = name, custom_config = preserved }
	end
	return nodes
end

local function main()
	local file = assert(io.open(arg[2], "r"))
	local raw = file:read(limit + 1)
	file:close()
	assert(raw and #raw <= limit)
	local source = decode(raw)
	if arg[1] == "generate" then
		phase = "generating the client profile"
		local args = decode(arg[3])
		assert(getmetatable(args) == object_mt)
		return json.encode(generate(source, args))
	end
	assert(arg[1] == "parse")
	return json.encode(parse(source, arg[3] or default_assets, arg[4] or "/usr/bin/xray"))
end

local ok, result = pcall(main)
if temporary then os.remove(temporary) end
if directory then os.remove(directory) end
if not ok then
	-- Do not expose credentials, profile data or command arguments.
	io.stderr:write("Xray JSON failed while ", phase, "\n")
	os.exit(1)
end
if not io.write(result) or not io.flush() then os.exit(1) end
