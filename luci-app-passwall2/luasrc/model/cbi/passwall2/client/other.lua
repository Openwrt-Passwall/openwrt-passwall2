local api = require "luci.passwall2.api"
api.set_default_cbi()

local fs = api.fs
local sys = api.sys
local has_singbox = api.finded_com("sing-box")
local has_xray = api.finded_com("xray")

local port_validate = function(self, value, t)
	return value:gsub("-", ":")
end

m = Map()

-- [[ Delay Settings ]]--
s = m:section(NamedSection, "@global_delay[0]", "global_delay", translate("Delay Settings"))

---- Open and close Daemon
o = s:option(Flag, "start_daemon", translate("Open and close Daemon"))
o.default = 1
o.rmempty = false

---- Delay Start
o = s:option(Value, "start_delay", translate("Delay Start"), translate("Units:seconds"))
o.default = "1"
o.rmempty = true

for index, value in ipairs({"stop", "start", "restart"}) do
	o = s:option(ListValue, value .. "_week_mode", translate(value .. " automatically mode"))
	o:value("", translate("Disable"))
	if value == "restart" then
		o:value(8, translate("Loop Mode"))
	end
	o:value(7, translate("Every day"))
	o:value(1, translate("Every Monday"))
	o:value(2, translate("Every Tuesday"))
	o:value(3, translate("Every Wednesday"))
	o:value(4, translate("Every Thursday"))
	o:value(5, translate("Every Friday"))
	o:value(6, translate("Every Saturday"))
	o:value(0, translate("Every Sunday"))

	o = s:option(Value, value .. "_time_mode", translate(value .. " Time"))
	o:value("0:00")
	for t = 0, 23 do
		if t == 12 then
			o:value(t .. ":30")
		elseif t == 23 then
			o:value(t .. ":59")
		else
			o:value(t .. ":00")
		end
	end
	o.default = "0:00"
	o.datatype = "timehhmm"
	o:depends(value .. "_week_mode", "0")
	o:depends(value .. "_week_mode", "1")
	o:depends(value .. "_week_mode", "2")
	o:depends(value .. "_week_mode", "3")
	o:depends(value .. "_week_mode", "4")
	o:depends(value .. "_week_mode", "5")
	o:depends(value .. "_week_mode", "6")
	o:depends(value .. "_week_mode", "7")

	o = s:option(ListValue, value .. "_interval_mode", translate(value .. " Interval(Hour)"))
	for t = 1, 24 do o:value(t, t .. " " .. translate("Hour")) end
	o.default = 2
	o:depends(value .. "_week_mode", "8")
end

-- [[ Forwarding Settings ]]--
s = m:section(NamedSection, "@global_forwarding[0]", "global_forwarding", translate("Forwarding Settings"))

---- TCP No Redir Ports
o = s:option(Value, "tcp_no_redir_ports", translate("TCP No Redir Ports"))
o:value("", translate("No patterns are used"))
o:value("1:65535", translate("All"))
o.validate = port_validate

---- UDP No Redir Ports
o = s:option(Value, "udp_no_redir_ports", translate("UDP No Redir Ports"),
	"<font color='red'>" ..
	translate("Fill in the ports you don't want to be forwarded by the agent, with the highest priority.") ..
	"</font>")
o:value("", translate("No patterns are used"))
o:value("1:65535", translate("All"))
o.validate = port_validate

---- TCP Redir Ports
o = s:option(Value, "tcp_redir_ports", translate("TCP Redir Ports"))
o:value("1:65535", translate("All"))
o:value("22,25,53,80,143,443,465,587,853,873,993,995,5222,8080,8443,9418", translate("Common Use"))
o:value("80,443", translate("Only Web"))
o.default = o.keylist[1]
o.validate = port_validate

---- UDP Redir Ports
o = s:option(Value, "udp_redir_ports", translate("UDP Redir Ports"))
o:value("1:65535", translate("All"))
o.default = o.keylist[1]
o.validate = port_validate

o = s:option(DummyValue, "tips", " ")
o.rawhtml = true
o.cfgvalue = function(t, n)
	return string.format('<font color="red">%s</font>',
	translate("The port settings support single ports and ranges.<br>Separate multiple ports with commas (,).<br>Example: 21,80,443,1000:2000."))
end

---- Use nftables
o = s:option(ListValue, "prefer_nft", translate("Prefer firewall tools"))
o.default = "1"
o:value("0", "Iptables")
o:value("1", "Nftables")

local has_tproxy, has_ipv6_tproxy = api.get_transparent_proxy_support()
if has_tproxy then
	o = s:option(ListValue, "tcp_proxy_way", translate("TCP Proxy Way"))
	o.default = "redirect"
	o:value("redirect", "REDIRECT")
	o:value("tproxy", "TPROXY")
	o:depends("ipv6_tproxy", false)
	o.remove = function(self, section)
		-- Do not delete while hidden
	end

	o = s:option(ListValue, "_tcp_proxy_way", translate("TCP Proxy Way"))
	o.default = "tproxy"
	o:value("tproxy", "TPROXY")
	o:depends("ipv6_tproxy", true)
	o.write = function(self, section, value)
		self.map:set(section, "tcp_proxy_way", value)
	end

	if has_ipv6_tproxy then
		o = s:option(Flag, "ipv6_tproxy", translate("IPv6 TProxy"),
			"<font color='red'>" ..
			translate("Experimental feature. Make sure that your node supports IPv6.") ..
			"</font>")
		o.default = 0
		o.rmempty = false
	end
end

o = s:option(Flag, "accept_icmp", translate("Hijacking ICMP (PING)"))
o.default = 0

o = s:option(Flag, "accept_icmpv6", translate("Hijacking ICMPv6 (IPv6 PING)"))
o:depends("ipv6_tproxy", true)
o.default = 0

function clean_text(text)
	local nbsp = string.char(0xC2, 0xA0)
	local fullwidth_space = string.char(0xE3, 0x80, 0x80)
	return text
		:gsub("\t", " ")
		:gsub(nbsp, " ")
		:gsub(fullwidth_space, " ")
		:gsub("^%s+", "")
		:gsub("%s+$", "\n")
		:gsub("\r\n", "\n")
		:gsub("[ \t]*\n[ \t]*", "\n")
end

local direct_ip_file = "/usr/share/passwall2/direct_ip"
o = s:option(TextValue, "direct_ip", translate("Direct IP List"), "<font color='red'>" .. translate("These had been joined ip addresses will connect directly (not entering the core).") .. "</font>")
o.rows = 15
o.wrap = "off"
o.cfgvalue = function(self, section)
	return fs.readfile(direct_ip_file) or ""
end
o.write = function(self, section, value)
	fs.writefile(direct_ip_file, value:gsub("\r\n", "\n"))
end
o.remove = function(self, section, value)
	fs.writefile(direct_ip_file, "")
end
o.validate = function(self, value)
	local ipmasks= {}
	value = clean_text(value)
	string.gsub(value, '[^' .. "\r\n" .. ']+', function(w) table.insert(ipmasks, api.trim(w)) end)
	for index, ipmask in ipairs(ipmasks) do
		if ipmask ~= "" and not ipmask:find("^#") and not ipmask:find("^geoip:") then
			if not ( datatypes.ipmask4(ipmask) or datatypes.ipmask6(ipmask) ) then
				return nil, ipmask .. " " .. translate("Not valid IP format, please re-enter!")
			end
		end
	end
	return value
end

local users = api.split(sys.exec('cut -d: -f1 /etc/passwd | grep -E -v "root"') or {}, "\n")
if #users > 0 then
	o = s:option(MultiValue, "direct_users", translate("Direct User"), "<font color='red'>" .. translate("The specified users will connect directly (not entering the core).") .. "</font>")
	for i, v in ipairs(users) do
		o:value(v)
	end
end

local groups = api.split(sys.exec('cut -d: -f1 /etc/group | grep -E -v "root"') or {}, "\n")
if #groups > 0 then
	o = s:option(MultiValue, "direct_groups", translate("Direct Group"), "<font color='red'>" .. translate("The specified groups will connect directly (not entering the core).") .. "</font>")
	for i, v in ipairs(groups) do
		o:value(v)
	end
end

if has_xray then
	s_xray = m:section(NamedSection, "@global_xray[0]", "global_xray", "Xray " .. translate("Settings"))

	o = s_xray:option(Flag, "fragment", translate("Fragment"), translate("TCP fragments, which can deceive the censorship system in some cases, such as bypassing SNI blacklists."))
	o.default = 0

	o = s_xray:option(ListValue, "fragment_packets", translate("Fragment Packets"), translate(" \"1-3\" is for segmentation at TCP layer, applying to the beginning 1 to 3 data writes by the client. \"tlshello\" is for TLS client hello packet fragmentation."))
	o.default = "tlshello"
	o:value("tlshello", "tlshello")
	o:value("1-1", "1-1")
	o:value("1-2", "1-2")
	o:value("1-3", "1-3")
	o:value("1-5", "1-5")
	o:depends("fragment", true)

	o = s_xray:option(Value, "fragment_lengths", translate("Fragment Length"), translate("Fragmented packet length (byte)"))
	o.default = "3-5,6-8,10-20"
	o:depends("fragment", true)

	o = s_xray:option(Value, "fragment_delays", translate("Fragment Delay"), translate("Fragmentation interval (ms)"))
	o.default = "10-20"
	o:depends("fragment", true)

	o = s_xray:option(Value, "fragment_maxSplit", translate("Max Split"), translate("Limit the maximum number of splits."))
	o.datatype = "or(uinteger,portrange)"
	o.default = "3-6"
	o:depends("fragment", true)

	o = s_xray:option(Flag, "noise", translate("Noise"), translate("UDP noise, Under some circumstances it can bypass some UDP based protocol restrictions."))
	o.default = 0

	o = s_xray:option(Flag, "sniffing_override_dest", translate("Override the connection destination address"))
	o.default = 0
	o.description = translate("Override the connection destination address with the sniffed domain.<br />Otherwise use sniffed domain for routing only.<br />If using shunt nodes, configure the domain shunt rules correctly.")

	o = s_xray:option(Flag, "route_only", translate("Sniffing Route Only"))
	o.default = 0
	o:depends("sniffing", true)

	local domains_excluded = string.format("/usr/share/%s/domains_excluded", m.config)
	o = s_xray:option(TextValue, "excluded_domains", translate("Excluded Domains"), translate("If the traffic sniffing result is in this list, the destination address will not be overridden."))
	o.rows = 15
	o.wrap = "off"
	o.cfgvalue = function(self, section) return fs.readfile(domains_excluded) or "" end
	o.write = function(self, section, value) fs.writefile(domains_excluded, value:gsub("\r\n", "\n")) end
	o:depends({sniffing_override_dest = true})

	o = s_xray:option(Value, "buffer_size", translate("Buffer Size"), translate("Buffer size for every connection (kB)"))
	o.datatype = "uinteger"

	s_xray_noise = m:section(TypedSection, "xray_noise_packets", translate("Xray Noise Packets"),"<font color='red'>" .. translate("To send noise packets, select \"Noise\" in Xray Settings.") .. "</font>")
	s_xray_noise.template = "cbi/tblsection"
	s_xray_noise.sortable = true
	s_xray_noise.anonymous = true
	s_xray_noise.addremove = true

	s_xray_noise.create = function(e, t)
		local uid = "xray_noise_" .. api.gen_random_char(5)
		TypedSection.create(e, uid)
	end

	s_xray_noise.remove = function(self, section)
		local o = m:get(section) or {}
		if o[".type"] == self.sectiontype then
			for k, v in pairs(self.children) do
				v.rmempty = true
				v.validate = nil
			end
			TypedSection.remove(self, section)
		end
	end

	o = s_xray_noise:option(Flag, "enabled", translate("Enable"))
	o.default = 1
	o.rmempty = false

	o = s_xray_noise:option(ListValue, "type", translate("Type"))
	o:value("rand", "rand")
	o:value("array", "array")
	o:value("str", "str")
	o:value("hex", "hex")
	o:value("base64", "base64")

	o = s_xray_noise:option(Value, "packet", translate("Packet | Rand Length"))
	o.datatype = "minlength(1)"
	o.rmempty = false

	o = s_xray_noise:option(Value, "delay", translate("Delay (ms)"))
	o.datatype = "or(uinteger,portrange)"
	o.rmempty = false
end

if has_singbox then
	s = m:section(NamedSection, "@global_singbox[0]", "global_singbox", "Sing-Box " .. translate("Settings"))

	o = s:option(Flag, "record_fragment", "TLS Record " .. translate("Fragment"),
		translate("Split handshake data into multiple TLS records for better censorship evasion. Low overhead. Recommended to enable first."))
	o.default = 0

	o = s:option(Flag, "fragment", "TLS TCP " .. translate("Fragment"),
		translate("Split handshake into multiple TCP segments. Enhances obfuscation. May increase delay. Use only if needed."))
	o.default = 0
end

-- [[ Geo-Spoofing (Location & Time) ]]--
s = m:section(NamedSection, "@global_geo[0]", "global_geo",
	translate("Geo-Spoofing (Location & Time)"),
	"<font color='red'>" ..
	translate("Syncs the router timezone/clock and a location file with the proxy exit IP. Note: this cannot change real satellite GPS on client devices; it only removes the IP-geolocation and local-time mismatch.") ..
	"</font>")

o = s:option(Flag, "enabled", translate("Enable"))
o.default = 0
o.rmempty = false

o = s:option(Flag, "sync_timezone", translate("Sync system timezone to exit IP"))
o.default = 1
o:depends("enabled", true)

o = s:option(Flag, "force_override", translate("Force override local time"),
	translate("Overwrite the timezone even if it was set manually."))
o.default = 1
o:depends("sync_timezone", true)

o = s:option(Flag, "use_proxy", translate("Query geo API through the proxy"),
	translate("Recommended: detect the proxy exit location, not the WAN IP."))
o.default = 1
o:depends("enabled", true)

o = s:option(Value, "socks_port", translate("SOCKS port for detection"),
	translate("Leave empty to use the global SOCKS port."))
o.datatype = "port"
o:depends("use_proxy", true)

o = s:option(Value, "geo_api", translate("Geo API URL"))
o.default = "https://ipwho.is/"
o:value("https://ipwho.is/", "ipwho.is")
o:value("http://ip-api.com/json/", "ip-api.com")
o:depends("enabled", true)

o = s:option(Value, "update_interval", translate("Update interval (seconds)"),
	translate("Seconds between re-detections. 0 = run once at start."))
o.datatype = "uinteger"
o.default = "600"
o:depends("enabled", true)

o = s:option(Value, "fail_threshold", translate("Failure threshold"),
	translate("After this many consecutive failed detections, keep the last known location and time instead of reverting."))
o.datatype = "range(1,20)"
o.default = "3"
o:depends("enabled", true)

o = s:option(Flag, "ntp_sync", translate("Restart NTP after timezone change"))
o.default = 0
o:depends("sync_timezone", true)

o = s:option(Flag, "restore_on_stop", translate("Restore original timezone on stop"),
	translate("Put the router timezone back when the service stops or Geo-Spoofing is disabled."))
o.default = 1
o:depends("enabled", true)

o = s:option(Flag, "store_ip", translate("Store exit IP in location file"),
	"<font color='red'>" .. translate("Privacy: the exit IP is written to /tmp/passwall2_location.json in plain text. Leave disabled unless you need it.") .. "</font>")
o.default = 0
o:depends("enabled", true)

o = s:option(Flag, "allow_insecure", translate("Allow insecure TLS for the Geo API"),
	"<font color='red'>" .. translate("Skips certificate verification; only for a self-hosted API with a private certificate.") .. "</font>")
o.default = 0
o:depends("enabled", true)

o = s:option(Flag, "debug", translate("Debug log"))
o.default = 0
o:depends("enabled", true)

return api.return_map(m)
