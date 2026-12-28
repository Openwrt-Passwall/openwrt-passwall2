#!/usr/bin/lua
-- Preserve empty objects, arrays and JSON nulls in user-supplied profiles.
local json = require "dkjson"
local object_mt = { __jsontype = "object" }
local array_mt = { __jsontype = "array" }
local default_assets = "/usr/share/v2ray/"
local limit = 2 * 1024 * 1024
local phase = "reading input"
local directory, temporary

local function decode(raw)
	local value, pos, err = json.decode(raw, 1, json.null, object_mt, array_mt)
	assert(not err and not raw:find("%S", pos))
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
	inbound.listen = address and address ~= "" and address or "127.0.0.1"
	inbound.port = listener_port(args[prefix .. "port"])
	local settings = setmetatable({}, object_mt)
	if user and user ~= "" and pass and pass ~= "" then
		settings.accounts = { { user = user, pass = pass } }
	end
	if inbound.protocol == "socks" then
		settings.auth = settings.accounts and "password" or "noauth"
		settings.udp = true
	end
	inbound.settings = settings
end

local function generate(profile, args)
	local socks, http = validate(profile)
	configure(socks, args)
	if args.local_http_port and args.local_http_port ~= "" then
		if not http then
			local tag = (socks.tag or "passwall2") .. "-http"
			http = { protocol = "http", tag = tag }
			table.insert(profile.inbounds, http)
			for _, rule in ipairs(profile.routing and profile.routing.rules or {}) do
				local tags = rule.inboundTag
				if socks.tag and getmetatable(tags) == array_mt then
					for _, name in ipairs(tags) do
						if name == socks.tag then
							table.insert(tags, tag)
							break
						end
					end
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
		local stream = outbound.streamSettings or {}
		stream.sockopt = stream.sockopt or {}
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
	local process = assert(io.popen([[
		umask 077
		dir=$(mktemp -d /tmp/passwall2-json-check.XXXXXX) || exit 1
		: > "$dir/config.json" && echo "$dir"
	]], "r"))
	local path = process:read("*l")
	process:close()
	assert(path and path:match("^/tmp/passwall2%-json%-check%.[%w]+$"))
	directory = path
	temporary = directory .. "/config.json"
	local command = "XRAY_LOCATION_ASSET=" .. shellquote(assets) .. " " .. shellquote(core) ..
		" run -test -format json -config " .. shellquote(temporary) .. " >/dev/null 2>&1"
	for i, profile in ipairs(profiles) do
		phase = "validating profile " .. i
		local name = profile.remarks
		if not name or name == "" or name == json.null then name = profile.name end
		assert(type(name) == "string")
		name = name:gsub("^%s+", ""):reverse():gsub("^%s+", ""):reverse()
		assert(name ~= "" and not name:find("[\r\n]") and not names[name])
		names[name] = true
		-- Save the original before replacing the runtime listeners and socket marks.
		local preserved = json.encode(profile)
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
		return json.encode(generate(source, decode(arg[3])))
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
io.write(result)
