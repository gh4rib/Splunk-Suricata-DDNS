-- ddns_lib.lua
-- Shared code for the dynamic DNS rules in local-ddns.rules (sids 1000301-1000312), rev 2.
-- Rules do not load this file directly: each ddns_*.lua wrapper sets DDNS_MODE and
-- loads this file from its own directory with dofile().
-- Tested on Suricata 6.0.4 and 7.0.3 (LuaJIT build).
--
-- Modes (set by the wrapper):
--   ddns, expose, device, update   DNS query for a name in that category       1000301-1000304
--   tunnel                          encoded data or TXT/NULL under a DDNS host  1000305
--   answer                          DDNS name resolved to an address            1000306
--   sni                             TLS server name of a DDNS host (port 443)   1000307, 1000309, 1000311
--   http                            HTTP Host of a DDNS host (port 80)          1000308, 1000310, 1000312
-- sni and http modes only match the categories in DDNS_CATS, set by the wrapper.
--
-- rev 2: http mode; category filter for sni / http; HTTP DDNS update requests report the
--        host names being updated (never the token or password); answers report whether the
--        addresses are public, private or loopback / sinkhole.
--
-- On a match these flow variables are set; Suricata adds them to the alert JSON
-- under "metadata" (they use the prefix ddns_, so they never mix with the dnst_ ones):
--   flowvars  ddns_client       client IP
--             ddns_server       DNS server (query/answer) or TLS server (sni)
--             ddns_provider     provider, from ddns-domains.txt
--             ddns_category     ddns, expose, device or update
--             ddns_zone         the listed domain that matched, e.g. duckdns.org
--             ddns_host         the host someone registered, e.g. myhost.duckdns.org
--             ddns_name         the full query name or TLS server name
--             ddns_qtype        record type of the query
--             ddns_hosts_seen   up to 5 hosts of this category this client used recently
--             ddns_first_seen   first time this client used this host (UTC)
--             ddns_reason       tunnel mode: why it matched
--             ddns_resolved     answer mode: addresses and CNAME targets in the answer
--             ddns_answer_kind  answer mode: public, private, loopback (sinkhole) or mixed
--             ddns_http         http mode: "path=<URI path, no query string>" and, for the update
--                               category, "action=update|check-ip hosts=<host names being
--                               updated> ip=<address requested>" (never the token or password)
--   flowints  ddns_lookups      times this client used this host in the window
--             ddns_hosts        different hosts of this category the client used
--             ddns_sub_len      tunnel mode: characters in front of the host
--             ddns_ttl          answer mode: lowest TTL in the answer

---------------------------------------------------------------- settings
local DOMAINS_FILE    = "/etc/suricata/ddns-domains.txt"
local EXCEPTIONS_FILE = "/etc/suricata/ddns-exceptions.txt"
local WINDOW          = 500    -- seconds: history per client, and pause before the same
                               -- client + host alerts again (query, answer, sni modes)
local HOSTS_SHOWN     = 5      -- hosts listed in ddns_hosts_seen
local MAX_CLIENTS     = 5000   -- memory guard: clients kept per thread
local SUB_MIN_LEN     = 25     -- tunnel mode: characters of data in front of the host
local SUB_MIN_ENTROPY = 3.5    -- tunnel mode: bits per character for that data
local TUNNEL_QTYPES   = { TXT = true, NULL = true }   -- tunnel mode: record types that alone match

---------------------------------------------------------------- mode
local MODE = DDNS_MODE
local CATS = DDNS_CATS            -- sni / http: categories this rule reports
local QUERY_MODES = { ddns = true, expose = true, device = true, update = true }
local NAME = "ddns_lib.lua (" .. tostring(MODE) .. ")"

---------------------------------------------------------------- lists
local list, except = nil, nil

local function read_list(path, with_meta)
    local f = io and io.open(path, "r")
    if not f then return nil end
    local t = {}
    for line in f:lines() do
        line = string.gsub(line, "#.*$", "")
        local d, cat, prov = string.match(line, "^%s*(%S+)%s*(%S*)%s*(%S*)")
        if d then
            d = string.lower(d)
            d = string.gsub(d, "^%*?%.", "")
            d = string.gsub(d, "%.$", "")
            if with_meta then
                t[d] = { cat = (cat ~= "" and string.lower(cat)) or "ddns",
                         prov = (prov ~= "" and prov) or "unknown" }
            else
                t[d] = true
            end
        end
    end
    f:close()
    return t
end

local function load_lists()
    list = read_list(DOMAINS_FILE, true)
    if not list then
        list = {}
        SCLogWarning(NAME .. ": cannot read " .. DOMAINS_FILE .. ", the DDNS rules cannot match")
    end
    except = read_list(EXCEPTIONS_FILE, false) or {}
end

-- longest listed suffix of name: returns the key and its value
local function suffix_lookup(t, name)
    local s = name
    while s do
        local v = t[s]
        if v then return s, v end
        s = string.match(s, "^[^.]*%.(.+)$")
    end
    return nil
end

-- name -> zone, entry, host, sub, lname  (nil when not listed or on the exception list)
--   zone  listed domain, e.g. duckdns.org
--   host  zone plus the label in front of it, e.g. myhost.duckdns.org
--   sub   everything in front of host, e.g. "a.b" for a.b.myhost.duckdns.org
local function classify(name)
    if not list then load_lists() end
    local lname = string.gsub(string.lower(name), "%.$", "")
    if suffix_lookup(except, lname) then return nil end
    local zone, entry = suffix_lookup(list, lname)
    if not zone then return nil end
    local host, sub = zone, ""
    if #lname > #zone and entry.cat ~= "update" then
        local left = string.sub(lname, 1, #lname - #zone - 1)
        local label = string.match(left, "([^.]+)$") or left
        host = label .. "." .. zone
        if #left > #label then sub = string.sub(left, 1, #left - #label - 1) end
    end
    return zone, entry, host, sub, lname
end

---------------------------------------------------------------- helpers
local LOG2 = math.log(2)
local function entropy(s)
    local n = #s
    if n == 0 then return 0 end
    local count = {}
    for i = 1, n do
        local b = string.byte(s, i)
        count[b] = (count[b] or 0) + 1
    end
    local h = 0
    for _, c in pairs(count) do
        local p = c / n
        h = h - p * math.log(p)
    end
    return h / LOG2
end

local function utc(t)
    if os and os.date then return os.date("!%Y-%m-%dT%H:%M:%SZ", t) end
    return tostring(t)
end

---------------------------------------------------------------- per-client history
local state, nclients, calls = {}, 0, 0

local function sweep(now)
    for k, e in pairs(state) do
        if now - e.start > WINDOW then state[k] = nil; nclients = nclients - 1 end
    end
    if nclients > MAX_CLIENTS then state = {}; nclients = 0 end
end

-- records one use of host by client; returns the client's entry and the host's entry
local function remember(client, host, now)
    calls = calls + 1
    if calls % 5000 == 0 or nclients > MAX_CLIENTS then sweep(now) end
    local e = state[client]
    if not e or now - e.start > WINDOW then
        if not e then nclients = nclients + 1 end
        e = { start = now, hosts = {}, order = {}, nhosts = 0 }
        state[client] = e
    end
    local h = e.hosts[host]
    if not h then
        h = { count = 0, first = now, alerted = nil }
        e.hosts[host] = h
        e.nhosts = e.nhosts + 1
        e.order[#e.order + 1] = host
        if #e.order > HOSTS_SHOWN then table.remove(e.order, 1) end
    end
    h.count = h.count + 1
    return e, h
end

-- true once per client + host per WINDOW
local function first_alert(h, now)
    if h.alerted and now - h.alerted <= WINDOW then return false end
    h.alerted = now
    return true
end

---------------------------------------------------------------- flow variables
local VARS = { "ddns_client", "ddns_server", "ddns_provider", "ddns_category", "ddns_zone",
               "ddns_host", "ddns_name", "ddns_qtype", "ddns_hosts_seen", "ddns_first_seen",
               "ddns_reason", "ddns_resolved", "ddns_answer_kind", "ddns_http" }   -- max 15 per script
local INTS = { "ddns_lookups", "ddns_hosts", "ddns_sub_len", "ddns_ttl" }
local VI, II = {}, {}
for i, v in ipairs(VARS) do VI[v] = i - 1 end
for i, v in ipairs(INTS) do II[v] = i - 1 end

local function setvar(name, value)
    if value == nil then return end
    value = tostring(value)
    SCFlowvarSet(VI[name], value, #value)
end
local function setint(name, value)
    if value == nil then return end
    SCFlowintSet(II[name], math.floor(value))
end

local function set_common(client, server, zone, entry, host, name, e, h)
    setvar("ddns_client", client)
    setvar("ddns_server", server)
    setvar("ddns_provider", entry.prov)
    setvar("ddns_category", entry.cat)
    setvar("ddns_zone", zone)
    setvar("ddns_host", host)
    setvar("ddns_name", name)
    setvar("ddns_hosts_seen", table.concat(e.order, ", "))
    setvar("ddns_first_seen", utc(h.first))
    setint("ddns_lookups", h.count)
    setint("ddns_hosts", e.nhosts)
end

---------------------------------------------------------------- modes
local function flow_info()
    local _, client, server = SCFlowTuple()
    local _, now = SCFlowTimestamps()
    return client, server, now
end

local function run_query()
    local queries = DnsGetQueries()
    if type(queries) ~= "table" then return 0 end
    local client, server, now = flow_info()
    if not client or not now then return 0 end
    for _, q in pairs(queries) do
        local name = q["rrname"]
        if name then
            local zone, entry, host, sub, lname = classify(name)
            if zone and entry.cat == MODE then
                local e, h = remember(client, host, now)
                if first_alert(h, now) then
                    set_common(client, server, zone, entry, host, lname, e, h)
                    setvar("ddns_qtype", q["type"])
                    return 1
                end
            end
        end
    end
    return 0
end

local function run_tunnel()
    local queries = DnsGetQueries()
    if type(queries) ~= "table" then return 0 end
    local client, server, now = flow_info()
    if not client or not now then return 0 end
    for _, q in pairs(queries) do
        local name, qtype = q["rrname"], q["type"]
        if name then
            local zone, entry, host, sub, lname = classify(name)
            -- labels starting with "_" are service names (_acme-challenge, _dmarc ...): not data
            if zone and entry.cat ~= "update" and sub ~= "" and string.sub(sub, 1, 1) ~= "_" then
                local data = string.gsub(sub, "%.", "")
                local reason = nil
                if #data >= SUB_MIN_LEN then
                    local ent = entropy(data)
                    if ent >= SUB_MIN_ENTROPY then
                        reason = string.format("encoded data in front of the host: %d characters, entropy %.2f", #data, ent)
                    end
                end
                if not reason and qtype and TUNNEL_QTYPES[qtype] then
                    reason = qtype .. " query for a name under a DDNS host"
                end
                if reason then
                    local e, h = remember(client, host, now)
                    set_common(client, server, zone, entry, host, lname, e, h)
                    setvar("ddns_qtype", qtype)
                    setvar("ddns_reason", reason)
                    setint("ddns_sub_len", #data)
                    return 1
                end
            end
        end
    end
    return 0
end

-- public, private or loopback (sinkhole) address
local function addr_kind(a)
    local o1, o2 = string.match(a, "^(%d+)%.(%d+)%.%d+%.%d+$")
    if o1 then
        o1, o2 = tonumber(o1), tonumber(o2)
        if o1 == 127 or o1 == 0 then return "loopback" end
        if o1 == 10 or (o1 == 172 and o2 >= 16 and o2 <= 31) or (o1 == 192 and o2 == 168)
           or (o1 == 100 and o2 >= 64 and o2 <= 127) or (o1 == 169 and o2 == 254) then return "private" end
        return "public"
    end
    local l = string.lower(a)
    if l == "::1" or l == "::" then return "loopback" end
    if string.match(l, "^f[cd]") or string.match(l, "^fe[89ab]") then return "private" end
    return "public"
end

local function run_answer()
    local answers = DnsGetAnswers()
    if type(answers) ~= "table" then return 0 end
    local first = answers[0] or answers[1]
    if not first or not first["rrname"] then return 0 end
    local zone, entry, host, sub, lname = classify(first["rrname"])
    if not zone then return 0 end

    local resolved, has_addr, ttl, kind = {}, false, nil, nil
    for _, a in pairs(answers) do
        local t, d = a["type"], a["addr"]
        if d and (t == "A" or t == "AAAA" or t == "CNAME") then
            resolved[#resolved + 1] = d
            if t ~= "CNAME" then
                has_addr = true
                local k = addr_kind(d)
                if not kind then kind = k elseif kind ~= k then kind = "mixed" end
            end
            local at = tonumber(a["ttl"])
            if at and (not ttl or at < ttl) then ttl = at end
        end
    end
    if not has_addr then return 0 end

    local client, server, now = flow_info()
    if not client or not now then return 0 end
    local e, h = remember(client, host, now)
    if not first_alert(h, now) then return 0 end
    set_common(client, server, zone, entry, host, lname, e, h)
    setvar("ddns_resolved", table.concat(resolved, ", "))
    setvar("ddns_answer_kind", kind)
    setint("ddns_ttl", ttl)
    return 1
end

local function run_sni()
    local sni = TlsGetSNI()
    if not sni or sni == "" then return 0 end
    local zone, entry, host, sub, lname = classify(sni)
    if not zone or (CATS and not CATS[entry.cat]) then return 0 end
    local client, server, now = flow_info()
    if not client or not now then return 0 end
    local e, h = remember(client, host, now)
    if not first_alert(h, now) then return 0 end
    set_common(client, server, zone, entry, host, lname, e, h)
    return 1
end

-- values of the named query-string parameters, kept only if they look like host names / IPs
local function params(query, names, pattern)
    local out, seen = {}, {}
    for k, v in string.gmatch("&" .. query, "&([^=&]+)=([^&]*)") do
        if names[string.lower(k)] then
            v = string.gsub(v, "%%2[Cc]", ",")
            for item in string.gmatch(v, "[^,]+") do
                item = string.lower(item)
                if #item <= 253 and string.match(item, pattern) and not seen[item] and #out < 5 then
                    seen[item] = true; out[#out + 1] = item
                end
            end
        end
    end
    return table.concat(out, ",")
end
local HOST_PARAMS = { hostname = true, host = true, hosts = true, domains = true, domain = true,
                      hn = true, name = true, zone = true }
local IP_PARAMS = { myip = true, ip = true, ipv4 = true, ipv6 = true, myipv6 = true, addr = true }

local function run_http()
    local h = HttpGetRequestHost()
    if not h or h == "" then return 0 end
    h = string.gsub(h, ":%d+$", "")
    local zone, entry, host, sub, lname = classify(h)
    if not zone or (CATS and not CATS[entry.cat]) then return 0 end
    local client, server, now = flow_info()
    if not client or not now then return 0 end
    local e, hh = remember(client, host, now)
    if not first_alert(hh, now) then return 0 end
    set_common(client, server, zone, entry, host, lname, e, hh)
    local uri = HttpGetRequestUriRaw() or ""
    local path, query = string.match(uri, "^([^?]*)%??(.*)$")
    path = string.gsub(path or "", "[%c\"]", "?")
    if #path > 100 then path = string.sub(path, 1, 100) .. "..." end
    local out = "path=" .. path
    if entry.cat == "update" then
        local hosts = params(query or "", HOST_PARAMS, "^[%w%-%._]+$")
        local ip = params(query or "", IP_PARAMS, "^[%x:%.]+$")
        local lp = string.lower(path)
        local is_update = hosts ~= "" or string.find(lp, "update", 1, true) or string.find(lp, "/nic/", 1, true)
        out = "action=" .. (is_update and "update" or "check-ip") .. " " .. out
        if hosts ~= "" then out = out .. " hosts=" .. hosts end
        if ip ~= "" then out = out .. " ip=" .. ip end
    end
    setvar("ddns_http", out)
    return 1
end

---------------------------------------------------------------- Suricata entry points
function init(args)
    local needs = {}
    if MODE == "answer" then
        needs["dns.response"] = tostring(true)
    elseif MODE == "sni" then
        needs["tls"] = tostring(true)
    elseif MODE == "http" then
        needs["http.request_headers"] = tostring(true)
    else
        needs["dns.request"] = tostring(true)
    end
    needs["flowvar"] = VARS
    needs["flowint"] = INTS
    return needs
end

local runner
if QUERY_MODES[MODE] then runner = run_query
elseif MODE == "tunnel" then runner = run_tunnel
elseif MODE == "answer" then runner = run_answer
elseif MODE == "sni" then runner = run_sni
elseif MODE == "http" then runner = run_http
end

local warned = false
function match(args)
    if not runner then
        if not warned then warned = true; SCLogWarning(NAME .. ": unknown DDNS_MODE") end
        return 0
    end
    local ok, res = pcall(runner)
    if ok then return res end
    if not warned then warned = true; SCLogWarning(NAME .. " error: " .. tostring(res)) end
    return 0
end
