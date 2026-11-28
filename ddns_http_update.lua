-- ddns_http_update.lua  -  used by rule 1000312 in local-ddns.rules: HTTP request to a DDNS update or check-IP service (port 80)
-- All logic is in ddns_lib.lua, which must be in the same directory as this file.
-- Tested on Suricata 6.0.4 and 7.0.3 (LuaJIT build).
DDNS_MODE = "http"
DDNS_CATS = { update = true }
local here = string.match(debug.getinfo(1, "S").source, "^@(.*[/\\])") or ""
dofile(here .. "ddns_lib.lua")
