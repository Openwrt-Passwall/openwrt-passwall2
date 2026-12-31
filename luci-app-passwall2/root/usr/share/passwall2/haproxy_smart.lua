-- Read HAProxy's own health checks. Only the local Runtime API is updated.
local function targets(config)
	local result, pool = {}
	for line in config:gmatch("[^\n]+") do
		if line:match("^%S") then pool = line:match("^listen (%d+)$") end
		local name, weight = line:match("^%s*server (M%d+%-%S+) %S+ weight (%d+)")
		if pool and name and name:match("^[%w_.:%-]+$") then
			local key = pool .. "/" .. name
			result[key] = {base = tonumber(weight), probe = line:match(" track (%S+)") or key}
		end
	end
	return result
end

local function snapshot(csv)
	local columns, rows = {}, {}
	for line in csv:gmatch("[^\r\n]+") do
		local fields = {}
		for field in (line .. ","):gmatch("([^,]*),") do fields[#fields+1] = field end
		if fields[1] == "# pxname" then
			for i, field in ipairs(fields) do columns[field] = i end
		elseif columns.svname and fields[columns.svname] then
			rows[fields[1] .. "/" .. fields[columns.svname]] = {
				status = fields[columns.status], weight = tonumber(fields[columns.weight]),
				fail = tonumber(fields[columns.chkfail]), down = tonumber(fields[columns.chkdown]),
				ms = tonumber(fields[columns.check_duration])
			}
		end
	end
	return rows
end

local function adjust(nodes, csv, update)
	local rows = snapshot(csv)
	for key, node in pairs(nodes) do
		local server, probe = rows[key], rows[node.probe]
		if server and probe and server.status and probe.status then
			local failed = probe.fail and node.fail and probe.fail > node.fail
			-- A whole outage may fit between two samples.
			if probe.down and node.down and probe.down > node.down then
				node.recovering = true
			end
			node.down = probe.down
			if probe.status:match("^DOWN") then
				node.recovering = true
			elseif server.status:match("^UP") and probe.status:match("^UP") and
				server.weight and server.weight > 0 and probe.ms and probe.ms >= 0 then
				-- Full weight up to 250 ms, half at 500 ms, floor at 10%.
				local ratio = math.max(0.1, 250 / math.max(250, probe.ms))
				local degraded = failed or probe.status ~= "UP" or server.status ~= "UP"
				if degraded then ratio = math.min(ratio, 0.5) end
				if node.recovering then ratio = 0.1 end
				local target = math.max(1, math.floor(node.base * ratio + 0.5))
				local step = math.max(1, math.ceil(node.base / 10))
				local weight = math.min(target, server.weight + step)
				if degraded then weight = math.min(weight, server.weight) end
				if weight == server.weight or update("set server " .. key .. " weight " .. weight) then
					-- Consume failures only after a successful update.
					node.fail = probe.fail
					node.recovering = false
				end
			end
		end
	end
end

if not arg[1] then return {targets=targets, adjust=adjust} end
local nixio = require "nixio"
require "nixio.util"
local path = arg[1]
local file = assert(io.open(path .. "/config.cfg"))
local nodes = targets(file:read("*a"))
file:close()
local function request(command)
	local sock = nixio.socket("unix", "stream")
	if not sock then return end
	sock:setopt("socket", "rcvtimeo", 3)
	sock:setopt("socket", "sndtimeo", 3)
	local reply
	if sock:connect(path .. "/haproxy.sock") and sock:sendall(command .. "\n") then
		reply = sock:readall()
	end
	sock:close()
	return reply
end

local interval = math.max(20, tonumber((arg[2] or ""):match("^%d+")) or 60)
while true do
	local csv = request("show stat")
	if csv then
		adjust(nodes, csv, function(command)
			local reply = request(command)
			return reply and reply:match("^%s*$")
		end)
	end
	nixio.nanosleep(csv and interval or 5)
end
